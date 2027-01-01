import nodemailer from 'nodemailer';

const transport = nodemailer.createTransport(process.env.SMTP_URL);

export function mailCode(to, code) {
  return transport.sendMail({ from: 'desk@ironledger.example', to, subject: 'Login code', text: `Your code is ${code}` });
}
