import { Router } from "express";
import { banLearner, publishCourse } from "../controllers/profile";
import { adminOnly, maybeSignedIn, signedIn } from "../middleware";

const admin = Router();

admin.post("/courses/:courseId/publish", signedIn, adminOnly, publishCourse);
admin.post("/learners/:learnerId/ban", maybeSignedIn, banLearner);

export default admin;
