import express from "express";
//controllers
import {
  createPasswordEntry,
  sharePasswordEntry,
  removeSharedPassword,
  updatePassword,
  deletePassword,
  getAllPasswords,
  getPasswordById,
  getSecurityScore,
  getAllPasswordScore,
  sharedPasswordsByUser,
  sharedPasswordsByOther,
  removeSharedPasswordWithOther,
  requestPasswordTransfer,
  getPasswordTransferRequests,
  approvePasswordTransfer,
  rejectPasswordTransfer,
  getAllPasswordByUrlAndSearch,
} from "../controllerr/credential.js";
import { authenticateToken } from "../middleware/authMiddleware.js";

const router = express.Router();

router.post("/create-password", authenticateToken, createPasswordEntry);
router.post("/share-password", authenticateToken, sharePasswordEntry);
router.delete(
  "/remove-shared-password",
  authenticateToken,
  removeSharedPassword,
);
router.put("/update-password", authenticateToken, updatePassword);
router.delete("/remove-password", authenticateToken, deletePassword);
router.get("/get-all-passwords", authenticateToken, getAllPasswords);
router.get("/get-password-by-id", authenticateToken, getPasswordById);
router.get("/get-security-score", authenticateToken, getSecurityScore);
router.get("/get-all-password-scores", authenticateToken, getAllPasswordScore);
router.get(
  "/get-shared-password-by-user",
  authenticateToken,
  sharedPasswordsByUser,
);
router.get(
  "/get-shared-password-by-other",
  authenticateToken,
  sharedPasswordsByOther,
);
router.delete(
  "/remove-shared-password-with-other",
  authenticateToken,
  removeSharedPasswordWithOther,
);
// Request transfer
router.post(
  "/password-transfer/request",
  authenticateToken,
  requestPasswordTransfer,
);

// Get owner requests
router.get(
  "/password-transfer/requests",
  authenticateToken,
  getPasswordTransferRequests,
);

// Approve
router.patch(
  "/password-transfer/requests/:requestId/approve",
  authenticateToken,
  approvePasswordTransfer,
);

// Reject
router.patch(
  "/password-transfer/requests/:requestId/reject",
  authenticateToken,
  rejectPasswordTransfer,
);

router.get(
  "/passwords/search",
  authenticateToken,
  getAllPasswordByUrlAndSearch,
);

router.get(
  "/passwords/match-url",
  authenticateToken,
  getAllPasswordByUrlAndSearch,
);
export default router;
