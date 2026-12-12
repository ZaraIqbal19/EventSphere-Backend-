const nodemailer = require("nodemailer");


async function sendemail(useremail,subject,message)
{
  const transporter = nodemailer.createTransport({
  host: "smtp.gmail.com",
  port: 587,
  secure: false, // use STARTTLS (upgrade connection to TLS after connecting)
  auth: {
  user: process.env.EMAIL_USER,
  pass: process.env.EMAIL_PASS,
},
});

try {
  const info = await transporter.sendMail({
    from: process.env.EMAIL_USER, // sender address
    to: useremail, // list of recipients
    subject: subject, // subject line
    text: message, // plain text body
    html: message, // HTML body
  });

  console.log("Message sent: %s", info.messageId);
  // Preview URL is only available when using an Ethereal test account
  console.log("Preview URL: %s", nodemailer.getTestMessageUrl(info));
} catch (err) {
  console.error("Error while sending mail:", err);
}

    console.log("Running...")
}
module.exports = sendemail