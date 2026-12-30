import mongoose, { Schema, model, models } from "mongoose";

export async function connect() {
  if (mongoose.connection.readyState === 0) await mongoose.connect(process.env.MONGODB_URI!);
}

const EpisodeSchema = new Schema(
  {
    series: { type: String, required: true, index: true },
    number: { type: Number, required: true, min: 1 },
    title: { type: String, required: true, maxlength: 140 },
    script: { type: String, default: "", maxlength: 20000 },
    artistId: { type: String, required: true },
    pages: [String],
  },
  { timestamps: true },
);

const CommentSchema = new Schema(
  {
    episodeId: { type: Schema.Types.ObjectId, ref: "Episode", required: true, index: true },
    authorName: { type: String, required: true },
    text: { type: String, required: true, maxlength: 2000 },
  },
  { timestamps: true },
);

export const Episode = models.Episode ?? model("Episode", EpisodeSchema);
export const Comment = models.Comment ?? model("Comment", CommentSchema);
