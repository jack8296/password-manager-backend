import express from "express";
//controller
import { passwordAndCategorySecurity } from "../controllerr/summary.js";
import { authenticateToken } from "../middleware/authMiddleware.js";

const router = express.Router();

router.get("/dashboard-summary",authenticateToken,passwordAndCategorySecurity);

export default router;