import mongoose from "mongoose";

const { Schema, model } = mongoose;

export const Member = model(
  "Member",
  new Schema({
    name: { type: String, required: true, maxlength: 80 },
    email: { type: String, required: true, unique: true, lowercase: true },
    passwordHash: { type: String, required: true },
    role: { type: String, enum: ["member", "coordinator"], default: "member" },
    points: { type: Number, default: 0 },
    resetCode: String,
    resetExpires: Date,
  })
);

export const Ride = model(
  "Ride",
  new Schema({
    driver: { type: Schema.Types.ObjectId, ref: "Member", required: true },
    from: { type: String, required: true },
    to: { type: String, required: true },
    leavesAt: { type: Date, required: true },
    seats: { type: Number, min: 1, max: 8, required: true },
    riders: [{ type: Schema.Types.ObjectId, ref: "Member" }],
    pickupNote: String,
  })
);

export const FuelCard = model(
  "FuelCard",
  new Schema({
    code: { type: String, unique: true, required: true },
    points: { type: Number, min: 1, required: true },
    usedBy: { type: Schema.Types.ObjectId, ref: "Member", default: null },
  })
);
