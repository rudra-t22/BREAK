import { Router } from "express";
import { progress, saveNote } from "../controllers/profile";
import { signedIn } from "../middleware";

const me = Router();
me.use(signedIn);

me.get("/progress", progress);
me.put("/notes", saveNote);

export default me;
