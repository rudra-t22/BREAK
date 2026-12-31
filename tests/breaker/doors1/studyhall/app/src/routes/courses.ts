import { Router } from "express";
import * as courses from "../controllers/courses";
import { maybeSignedIn, signedIn } from "../middleware";

export const courseRouter = Router();

courseRouter.get("/", courses.catalogue);
courseRouter.get("/:courseId", maybeSignedIn, courses.overview);
courseRouter.post("/:courseId/enrol", signedIn, courses.enrol);
courseRouter.get("/:courseId/lessons", signedIn, courses.lessons);
courseRouter.post("/:courseId/lessons", signedIn, courses.addLesson);
courseRouter.delete("/:courseId/lessons/:lessonId", signedIn, courses.removeLesson);
courseRouter.get("/:courseId/gradebook", signedIn, courses.gradebook);
courseRouter.post("/:courseId/lessons/:lessonId/submissions", signedIn, courses.submit);
