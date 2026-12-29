import { PrismaClient } from '@prisma/client';
import nodemailer from 'nodemailer';
import Stripe from 'stripe';

export const prisma = new PrismaClient();
export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
export const mailer = nodemailer.createTransport(process.env.SMTP_URL);
