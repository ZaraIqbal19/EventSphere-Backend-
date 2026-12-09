const nodemailer = require("nodemailer");


async function sendemail(useremail,subject,message)
{
  const transporter = nodemailer.createTransport({
  host: "smtp.gmail.com",
  port: 587,
  secure: false, // use STARTTLS (upgrade connection to TLS after connecting)
  auth: {
    user: "zara3019iqbal@gmail.com",
    pass: "vsxmmroyhbnwadkb",
  },
});

try {
  const info = await transporter.sendMail({
    from: 'zara3019iqbal@gmail.com', // sender address
    to: useremail, // list of recipients
    subject: subject, // subject line
    text: "Hello world?", // plain text body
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