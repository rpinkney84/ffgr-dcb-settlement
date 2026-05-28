const express = require("express");
const crypto = require("crypto");

const app = express();

app.use(express.json({
  verify: (req, res, buf) => {
    req.rawBody = buf;
  }
}));

const DCB_SECRET = process.env.DCB_WEBHOOK_SECRET;

function verifySignature(rawBody, signature) {
  if (!signature) return false;

  const expected = crypto
    .createHmac("sha256", DCB_SECRET)
    .update(rawBody)
    .digest("hex");

  try {
    return crypto.timingSafeEqual(
      Buffer.from(expected),
      Buffer.from(signature)
    );
  } catch {
    return false;
  }
}

app.get("/", (req, res) => {
  res.json({
    online: true,
    service: "FFGR DCB Settlement Receiver"
  });
});

app.post("/api/dcb/settlement", (req, res) => {
  const signature = req.headers["x-signature"];

  const valid = verifySignature(req.rawBody, signature);

  if (!valid) {
    return res.status(401).json({
      success: false,
      error: "Invalid signature"
    });
  }

  const payload = req.body;

  console.log("DCB PAYMENT NOTICE:", payload);

  return res.status(200).json({
    success: true,
    transfer_id: payload.transfer_id,
    status: "RECEIVED"
  });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
