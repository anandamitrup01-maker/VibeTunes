const { onCall, onRequest, HttpsError } = require('firebase-functions/v2/https');
const { defineSecret } = require('firebase-functions/params');
const admin = require('firebase-admin');
const Razorpay = require('razorpay');
const crypto = require('crypto');

admin.initializeApp();
const db = admin.firestore();
const { FieldValue, Timestamp } = admin.firestore;

const KEY_ID = defineSecret('RAZORPAY_KEY_ID');
const KEY_SECRET = defineSecret('RAZORPAY_KEY_SECRET');
const WEBHOOK_SECRET = defineSecret('RAZORPAY_WEBHOOK_SECRET');

const REGION = 'asia-south1';
const callableOpts = { region: REGION, secrets: [KEY_ID, KEY_SECRET], cors: true };

// Prices live on the server so the client can never change them.
const PLANS = {
  life: { price: 25 }
};
const LIFETIME_MS = 4102444800000;   // 1 Jan 2100

const safeEqual = (a, b) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

/**
 * Marks an order as paid and extends the user's premium expiry.
 * Idempotent: calling it twice for the same order never extends twice.
 * Shared by verifyPayment (browser) and razorpayWebhook (Razorpay servers).
 */
async function grantPremium(orderId, paymentId, expectedUid) {
  const oref = db.doc('orders/' + orderId);
  return db.runTransaction(async (t) => {
    const o = await t.get(oref);
    if (!o.exists) throw new HttpsError('not-found', 'Unknown order.');
    const { uid, planId, status } = o.data();
        if (!PLANS[planId])
      throw new HttpsError('failed-precondition', 'This order is for a plan that no longer exists.');
    if (expectedUid && uid !== expectedUid)
      throw new HttpsError('permission-denied', 'This order does not belong to your account.');

    const pref = db.doc('premium/' + uid);
    const p = await t.get(pref);
    const current = p.exists ? p.data().until.toMillis() : 0;
    if (status === 'paid') return current;

        const expiry = new Date(LIFETIME_MS);

    t.update(oref, { status: 'paid', paymentId, paidAt: FieldValue.serverTimestamp() });
    t.set(pref, {
      until: Timestamp.fromDate(expiry),
      planId,
      updatedAt: FieldValue.serverTimestamp()
    }, { merge: true });
    return expiry.getTime();
  });
}

// 1) Creates a Razorpay order with a server-defined amount.
exports.createOrder = onCall(callableOpts, async (req) => {
  if (!req.auth) throw new HttpsError('unauthenticated', 'Please sign in first.');
  const planId = req.data && req.data.planId;
  const plan = PLANS[planId];
  if (!plan) throw new HttpsError('invalid-argument', 'Invalid plan.');
    const cur = await db.doc('premium/' + req.auth.uid).get();
  if (cur.exists && cur.data().until.toMillis() >= LIFETIME_MS)
    throw new HttpsError('already-exists', 'You already have Lifetime Premium.');

  const rzp = new Razorpay({ key_id: KEY_ID.value(), key_secret: KEY_SECRET.value() });
  const order = await rzp.orders.create({
    amount: plan.price * 100,
    currency: 'INR',
    receipt: ('vt_' + Date.now()).slice(0, 40),
    notes: { uid: req.auth.uid, planId }
  });

  await db.doc('orders/' + order.id).set({
    uid: req.auth.uid,
    planId,
    amount: order.amount,
    status: 'created',
    createdAt: FieldValue.serverTimestamp()
  });
  return { orderId: order.id, amount: order.amount, keyId: KEY_ID.value() };
});

// 2) Verifies the checkout signature and grants premium.
exports.verifyPayment = onCall(callableOpts, async (req) => {
  if (!req.auth) throw new HttpsError('unauthenticated', 'Please sign in first.');
  const { orderId, paymentId, signature } = req.data || {};
  if (![orderId, paymentId, signature].every((x) => typeof x === 'string' && x))
    throw new HttpsError('invalid-argument', 'Missing payment details.');

  const expected = crypto.createHmac('sha256', KEY_SECRET.value())
    .update(orderId + '|' + paymentId).digest('hex');
  if (!safeEqual(expected, signature))
    throw new HttpsError('permission-denied', 'Payment verification failed.');

  const until = await grantPremium(orderId, paymentId, req.auth.uid);
  return { until };
});

// 3) Webhook safety net: grants premium even if the user closes the tab before verification.
exports.razorpayWebhook = onRequest({ region: REGION, secrets: [WEBHOOK_SECRET] }, async (req, res) => {
  const signature = req.get('x-razorpay-signature') || '';
  const expected = crypto.createHmac('sha256', WEBHOOK_SECRET.value()).update(req.rawBody).digest('hex');
  if (!safeEqual(expected, signature)) return res.status(400).send('Invalid signature');

  if (req.body.event === 'payment.captured') {
    const payment = req.body.payload.payment.entity;
    try {
      await grantPremium(payment.order_id, payment.id);
    } catch (e) {
     if (e.code === 'not-found' || e.code === 'failed-precondition') return res.status(200).send('Ignored');   // Not one of our orders, or a retired plan
      console.error('Webhook failed', e);
      return res.status(500).send('Retry');                                  // Razorpay will retry
    }
  }
  res.status(200).send('OK');
});