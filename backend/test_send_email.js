require('dotenv').config();
const nodemailer = require('nodemailer');

const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.GMAIL_USER,
    pass: process.env.GMAIL_APP_PASSWORD,
  },
  tls: { rejectUnauthorized: false }
});

const mailOptions = {
  from: process.env.GMAIL_USER,
  to: process.env.GMAIL_USER,
  subject: 'CEG Connect - SMTP Test',
  text: 'This is a test email from the local CEG Connect backend to verify Gmail SMTP.'
};

transporter.sendMail(mailOptions, (err, info) => {
  if (err) {
    console.error('SEND_ERROR', err);
    process.exit(1);
  } else {
    console.log('SEND_OK', info.response || info);
    process.exit(0);
  }
});
