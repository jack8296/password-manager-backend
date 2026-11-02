import { type } from "os";
import pool from "../db/database.js";

export const passwordAndCategorySecurity = async (req, res) => {
  const { userId } = req.query;
  if (!userId) {
    return res
      .status(404)
      .json({ message: "User id didn't found", status: "error" });
  }
  try {
    const [summaryData] = await pool.query(
      "SELECT total_passwords,total_categories,strength_label FROM vw_user_password_summary WHERE user_id = ?",
      [userId],
    );
    const { total_passwords, total_categories, strength_label, user } =
      summaryData[0] || {};
    const data = [
      {
        title: total_passwords,
        label: "Total Passwords",
        type: "password",
        id: 1,
      },
      {
        title: total_categories,
        label: "Total Category",
        type: "category",
        id: 2,
      },
      {
        title: strength_label,
        label: "Security Level",
        type: "security",
        id: 3,
      },
    ];
    return res.status(200).json({
      message: "Summery Successfuly loaded",
      status: "success",
      data: data,
    });
  } catch (error) {
    console.error("Error Fetching dashboard summary", error);
    res.status(500).json({ error: "Internal Server Error", status: "error" });
  }
};
