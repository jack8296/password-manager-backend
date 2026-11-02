import pool from "../db/database.js";
import { getPasswordStrength } from "../helper/passwordStrength.js";
//helpers
import { decryptPassword, encryptPassword } from "../helper/passwordHelper.js";
import {normalizeBaseUrl} from "../helper/normalizeBaseUrl.js";

export const createPasswordEntry = async (req, res) => {
  const {
    user_id,
    title,
    username,
    encrypted_password,
    url,
    notes,
    category_id,
  } = req.body;

  if (!title || !encrypted_password || !url || !category_id || !username) {
    return res.status(400).json({ error: "All fields are required" });
  }
   
 

  try {
    const hashedPassword = encryptPassword(encrypted_password);
    const [result] = await pool.query(
      `INSERT INTO passwords 
       (user_id, category_id, title,username, encrypted_password, url, notes,security_label,security_score)
       VALUES (?, ?, ?, ?, ?, ? , ? ,? ,?)`,
      [
        user_id,
        category_id || null,
        title,
        username || null,
        hashedPassword,
        url || null,
        notes || null,
        getPasswordStrength(encrypted_password)?.label,
        getPasswordStrength(encrypted_password)?.score
      ],
    );
    res.json({ message: "Password created", password_id: result.insertId });
  } catch (error) {
    console.error("Error creating password entry:", error);
    return res.status(500).json({ error: "Internal server error" });
  }
};

export const sharePasswordEntry = async (req, res) => {
  try {
    const { user_id, password_id, shared_with_user_id, permission_level } =
      req.body;

    // 1. Validate permission level
    if (!["VIEW", "EDIT"].includes(permission_level)) {
      return res.status(400).json({ error: "Invalid permission_level" });
    }

    // 2. Check if password exists and find owner
    const [pwRows] = await pool.query(
      "SELECT user_id AS owner_id FROM passwords WHERE password_id = ? and user_id = ?",
      [password_id, user_id],
    );
    if (!pwRows.length) {
      return res
        .status(403)
        .json({ error: "Not authorized to share this password" });
    }
    const ownerId = pwRows[0].owner_id;

    // 3. Verify if user_id is allowed (owner or has EDIT permission)
    let allowed = user_id === ownerId;
    if (!allowed) {
      const [shareRows] = await pool.query(
        "SELECT permission_level FROM shared_passwords WHERE password_id = ? AND shared_with_user_id = ?",
        [password_id, user_id],
      );
      if (shareRows.length && shareRows[0].permission_level === "EDIT") {
        allowed = true;
      }
    }
    if (!allowed) {
      return res
        .status(403)
        .json({ error: "Not authorized to share this password" });
    }
    // if (allowed) {
    //   return res
    //     .status(400)
    //     .json({ error: "Cannot share password with owner" });
    // }

    // 4. Check if this password is already shared with the same user
    const [existing] = await pool.query(
      "SELECT share_id FROM shared_passwords WHERE password_id = ? AND shared_with_user_id = ?",
      [password_id, shared_with_user_id],
    );

    if (existing.length) {
      return res
        .status(409) // Conflict
        .json({ error: "Password already shared with this user" });
    }

    // 5. Insert new share record
    const [result] = await pool.query(
      `INSERT INTO shared_passwords 
         (password_id, shared_by_user_id, shared_with_user_id, permission_level)
       VALUES (?, ?, ?, ?)`,
      [password_id, user_id, shared_with_user_id, permission_level],
    );

    return res.json({
      message: "Password shared successfully",
      share_id: result.insertId,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};

export const removeSharedPassword = async (req, res) => {
  try {
    const { user_id, share_id } = req.body;

    // 1. Check if the share exists
    const [shareRows] = await pool.query(
      "SELECT password_id, shared_with_user_id FROM shared_passwords WHERE share_id = ?",
      [share_id],
    );

    if (!shareRows.length) {
      return res.status(404).json({ error: "Shared password not found" });
    }

    const { password_id, shared_with_user_id } = shareRows[0];

    // 2. Get the owner of the password
    const [pwRows] = await pool.query(
      "SELECT user_id AS owner_id FROM passwords WHERE password_id = ?",
      [password_id],
    );

    if (!pwRows.length) {
      return res.status(404).json({ error: "Password not found" });
    }

    const ownerId = pwRows[0].owner_id;

    // 3. Only owner can remove share
    if (user_id !== ownerId) {
      return res
        .status(403)
        .json({ error: "Only the owner can remove a shared password" });
    }

    // 4. Delete the share
    await pool.query("DELETE FROM shared_passwords WHERE share_id = ?", [
      share_id,
    ]);

    return res.json({
      message: `Password unshared from user ${shared_with_user_id}`,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};

export const updatePassword = async (req, res) => {
  try {
    const {
      user_id,
      password_id,
      title,
      username,
      encrypted_password,
      url,
      notes,
      category_id,
    } = req.body;

    // --------------------------------------------------
    // 1. Validate required fields
    // --------------------------------------------------

    if (!user_id || !password_id) {
      return res.status(400).json({
        error: "user_id and password_id are required",
      });
    }

    // --------------------------------------------------
    // 2. Check password exists & get owner
    // --------------------------------------------------

    const [pwRows] = await pool.query(
      `SELECT user_id AS owner_id
       FROM passwords
       WHERE password_id = ?`,
      [password_id],
    );

    if (!pwRows.length) {
      return res.status(404).json({
        error: "Password not found",
      });
    }

    const ownerId = pwRows[0].owner_id;

    // --------------------------------------------------
    // 3. Permission check
    // --------------------------------------------------

    let allowed = Number(user_id) === Number(ownerId);

    if (!allowed) {
      const [shareRows] = await pool.query(
        `SELECT permission_level
         FROM shared_passwords
         WHERE password_id = ?
         AND shared_with_user_id = ?`,
        [password_id, user_id],
      );

      if (shareRows.length && shareRows[0].permission_level === "EDIT") {
        allowed = true;
      }
    }

    if (!allowed) {
      return res.status(403).json({
        error: "Not authorized to update this password",
      });
    }

    // --------------------------------------------------
    // 4. Build dynamic update
    // --------------------------------------------------

    const fields = [];
    const values = [];

    // Helper
    const hasValue = (value) => {
      return (
        value !== undefined && value !== null && String(value).trim() !== ""
      );
    };

    // --------------------------------------------------
    // 5. Normal fields
    // --------------------------------------------------

    if (hasValue(title)) {
      fields.push("title = ?");
      values.push(title);
    }

    if (hasValue(url)) {
      fields.push("url = ?");
      values.push(url);
    }

    if (notes !== undefined && notes !== null) {
      fields.push("notes = ?");
      values.push(notes);
    }

    if (hasValue(category_id)) {
      fields.push("category_id = ?");
      values.push(category_id);
    }

    // --------------------------------------------------
    // 6. EMAIL / USERNAME LOGIC
    // --------------------------------------------------

    /*
      CASE 1:
      email आएको छ
      username blank छ

      => email update
      => username update नगर्ने
    */

    /*
      CASE 2:
      username आएको छ

      => username update
      => email आएको छैन भने email touch नगर्ने
    */

    if (hasValue(username)) {
      fields.push("username = ?");
      values.push(username);
    }

    // --------------------------------------------------
    // 7. PASSWORD LOGIC
    // --------------------------------------------------

    /*
      Password आएको छ भने मात्र encrypt गरेर update गर्ने।

      Password:
      undefined
      null
      ""
      "   "

      भए existing password लाई change नगर्ने।
    */
    if (hasValue(encrypted_password)) {
      const hashedPassword = encryptPassword(encrypted_password);
      const passwordStrength = getPasswordStrength(encrypted_password);

      fields.push("encrypted_password = ?");
      fields.push("security_label = ?");
      fields.push("security_score = ?");

      values.push(
        hashedPassword,
        passwordStrength?.label,
        passwordStrength?.score
      );
    }


    // --------------------------------------------------
    // 8. Nothing to update
    // --------------------------------------------------

    if (!fields.length) {
      return res.status(400).json({
        error: "No valid fields provided for update",
      });
    }

    // --------------------------------------------------
    // 9. Always update updated_at
    // --------------------------------------------------

    fields.push("updated_at = NOW()");

    // password_id for WHERE
    values.push(password_id);

    // --------------------------------------------------
    // 10. Execute update
    // --------------------------------------------------

    const query = `
      UPDATE passwords
      SET ${fields.join(", ")}
      WHERE password_id = ?
    `;

    await pool.query(query, values);

    return res.status(200).json({
      message: "Password updated successfully",
    });
  } catch (err) {
    console.error("updatePassword error:", err);

    return res.status(500).json({
      error: "Internal server error",
    });
  }
};

export const deletePassword = async (req, res) => {
  try {
    const { user_id, password_id } = req.body;

    // 1. Check if password exists
    const [pwRows] = await pool.query(
      "SELECT user_id AS owner_id FROM passwords WHERE password_id = ?",
      [password_id],
    );

    if (!pwRows.length) {
      return res.status(404).json({ error: "Password not found" });
    }

    const ownerId = pwRows[0].owner_id;

    // 2. Only owner can delete
    if (user_id !== ownerId) {
      return res
        .status(403)
        .json({ error: "Only the owner can delete this password" });
    }

    // 3. Delete the password (shared entries will be removed automatically via ON DELETE CASCADE)
    await pool.query("DELETE FROM passwords WHERE password_id = ?", [
      password_id,
    ]);

    return res.json({ message: "Password deleted successfully" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};

export const getAllPasswords = async (req, res) => {
  try {
    const userId = Number(req.query.id);

    // Validate userId
    if (!userId) {
      return res.status(400).json({
        error: "Missing or invalid userId",
      });
    }

    // Pagination
    const limit = Number(req.query.limit) || 10;

    // Search
    const searchValue = req.query.search?.trim() || "";
    const search = `%${searchValue}%`;

    // Category ID
    const categoryId = req.query.category ? Number(req.query.category) : null;

    // Validate categoryId if provided
    if (
      req.query.category &&
      (!Number.isInteger(categoryId) || categoryId <= 0)
    ) {
      return res.status(400).json({
        error: "Invalid categoryId",
      });
    }

    /*
    |--------------------------------------------------------------------------
    | Main SQL
    |--------------------------------------------------------------------------
    */

    const sql = `
      -- ============================================================
      -- OWNED PASSWORDS
      -- ============================================================
      SELECT
        p.password_id,
        c.category_id,
        p.user_id AS owner_user_id,
        p.title,
        p.username,
        p.security_label,
        p.url,
        p.notes,
        p.created_at,
        p.updated_at,
        c.name AS category_name,

        'OWNER' AS access_type,

        NULL AS shared_by_user_id,
        NULL AS shared_by_name,
        NULL AS shared_with_user_id,
        NULL AS share_id,

        'EDIT' AS permission_level

      FROM passwords p

      LEFT JOIN categories c
        ON p.category_id = c.category_id

      WHERE p.user_id = ?

        -- Search by title
        AND p.title LIKE ?

        -- Category filter
        AND (? IS NULL OR c.category_id = ?)


      UNION ALL


      -- ============================================================
      -- SHARED PASSWORDS
      -- ============================================================
      SELECT
        p.password_id,
        c.category_id,
        p.user_id AS owner_user_id,
        p.title,
        p.username,
        p.security_label,
        p.url,
        p.notes,
        p.created_at,
        p.updated_at,
        c.name AS category_name,

        'SHARED' AS access_type,

        sp.shared_by_user_id,
        u.username AS shared_by_name,
        sp.shared_with_user_id,
        sp.share_id,
        sp.permission_level

      FROM shared_passwords sp

      LEFT JOIN passwords p
        ON sp.password_id = p.password_id

      LEFT JOIN categories c
        ON p.category_id = c.category_id

      LEFT JOIN register_users u
        ON sp.shared_by_user_id = u.user_id

      WHERE sp.shared_with_user_id = ?

        -- Do not include user's own passwords
        AND p.user_id <> ?

        -- Search by title
        AND p.title LIKE ?

        -- Category filter
        AND (? IS NULL OR c.category_id = ?)


      ORDER BY created_at DESC

      LIMIT ?;
    `;

    /*
    |--------------------------------------------------------------------------
    | Count SQL
    |--------------------------------------------------------------------------
    */

    const countSql = `
      SELECT COUNT(*) AS total

      FROM (

        -- ============================================================
        -- OWNED PASSWORD COUNT
        -- ============================================================
        SELECT
          p.password_id

        FROM passwords p

        LEFT JOIN categories c
          ON p.category_id = c.category_id

        WHERE p.user_id = ?

          AND p.title LIKE ?

          AND (? IS NULL OR c.category_id = ?)


        UNION ALL


        -- ============================================================
        -- SHARED PASSWORD COUNT
        -- ============================================================
        SELECT
          p.password_id

        FROM shared_passwords sp

        LEFT JOIN passwords p
          ON sp.password_id = p.password_id

        LEFT JOIN categories c
          ON p.category_id = c.category_id

        WHERE sp.shared_with_user_id = ?

          AND p.user_id <> ?

          AND p.title LIKE ?

          AND (? IS NULL OR c.category_id = ?)

      ) AS combined;
    `;

    /*
    |--------------------------------------------------------------------------
    | Execute Main Query
    |--------------------------------------------------------------------------
    */

    const [rows] = await pool.query(sql, [
      // OWNED
      userId,
      search,
      categoryId,
      categoryId,

      // SHARED
      userId,
      userId,
      search,
      categoryId,
      categoryId,

      // LIMIT
      limit,
    ]);

    /*
    |--------------------------------------------------------------------------
    | Execute Count Query
    |--------------------------------------------------------------------------
    */

    const [countResult] = await pool.query(countSql, [
      // OWNED
      userId,
      search,
      categoryId,
      categoryId,

      // SHARED
      userId,
      userId,
      search,
      categoryId,
      categoryId,
    ]);

    /*
    |--------------------------------------------------------------------------
    | Response
    |--------------------------------------------------------------------------
    */

    return res.status(200).json({
      total: countResult[0]?.total || 0,
      data: rows || [],
    });
  } catch (err) {
    console.error("Error in getAllPasswords:", err);

    return res.status(500).json({
      error: "Internal server error",
    });
  }
};
export const getPasswordById = async (req, res) => {
  try {
    const { userId, passwordId } = req.query;

    if (!userId || !passwordId) {
      return res.status(400).json({ error: "Missing userId or passwordId" });
    }

    const sql = `SELECT * FROM passwords WHERE password_id = ? AND user_id = ? LIMIT 1;`;
    // ⚡ FIX: order of params must match placeholders (password_id first, then user_id)
    const [rows] = await pool.query(sql, [passwordId, userId]);

    if (!rows || rows.length === 0) {
      return res.status(404).json({ error: "Password not found" });
    }

    const row = rows[0];
    const decrypted = decryptPassword(row.encrypted_password);

    return res.json({
      decrypted_password: decrypted,
      message: "Password retrieved successfully",
    });
  } catch (err) {
    console.error("Error in password see or copy:", err);
    return res.status(500).json({ error: "Internal server error" });
  }
};

export const getSecurityScore = async (req, res) => {
  try {
    const { userId } = req.query;

    if (!userId) {
      return res.status(400).json({ error: "Missing userId" });
    }

    // 1. Fetch all passwords for the user
    const [rows] = await pool.query(
      "SELECT encrypted_password FROM passwords WHERE user_id = ?",
      [userId],
    );

    if (!rows || rows.length === 0) {
      return res
        .status(404)
        .json({ error: "No passwords found for this user" });
    }

    // 2. Decrypt and analyze each password
    let totalScore = 0;
    rows.forEach((row) => {
      const decrypted = decryptPassword(row.encrypted_password);
      // Simple scoring: length + variety of char types
      let score = 0;
      if (decrypted.length >= 8) score += 1;
      if (decrypted.length >= 12) score += 1;
      if (decrypted.length >= 16) score += 1;
      if (/[A-Z]/.test(decrypted)) score += 1;
      if (/[a-z]/.test(decrypted)) score += 1;
      if (/[0-9]/.test(decrypted)) score += 1;
      if (/[^A-Za-z0-9]/.test(decrypted)) score += 1;
      if (score > 5) score = 5; // Cap max score
      totalScore += score;
    });

    const averageScore = totalScore / rows.length;

    // 3. Determine overall strength label
    const labels = ["WEAK", "FAIR", "GOOD", "STRONG", "VERY STRONG"];
    const strengthLabel = labels[Math.round(averageScore) - 1] || "Weak";

    return res.json({
      total_passwords: rows.length,
      average_score: averageScore.toFixed(2),
      strength_label: strengthLabel,
    });
  } catch (err) {
    console.error("Error in getSecurityScore:", err);
    return res.status(500).json({ error: "Internal server error" });
  }
};

export const getAllPasswordScore = async (req, res) => {
  const userId = req.query.userId;
  try {
    const [rows] = await pool.query(
      `select title,email,username,security_label from passwords where user_id = ?`,
      [userId],
    );
    return res.status(200).json({ data: rows });
  } catch (err) {
    console.error("Error in getAllPasswordScore:", err);
    return res.status(500).json({ error: "Internal server error" });
  }
};

export const passwordSummary = async () => {};

export const sharedPasswordsByUser = async (req, res) => {
  const userId = req.query.userId;
  try {
    const [rows] = await pool.query(
      `select user_id,share_id,shared_by,shared_to,permission_level,shared_at,title,username,url from view_shared_password where shared_by_user_id = ? order by  shared_at desc`,
      [userId],
    );
    return res.status(200).json({
      data: rows,
      message: " Shared password by user successfully retrived",
    });
  } catch (error) {
    console.error("Error in gettting password", error);
    return res.status(500).json({ error: "Internal server error" });
  }
};

export const sharedPasswordsByOther = async (req, res) => {
  const userId = req.query.userId;
  try {
    const [rows] = await pool.query(
      `SELECT
    user_id,
    password_id,
    share_id,
    shared_by,
    shared_to,
    permission_level,
    shared_at,
    title,
    username,
    url
FROM view_shared_password
WHERE shared_with_user_id = ? order by  shared_at desc`,
      [userId],
    );
    return res.status(200).json({
      data: rows,
      message: " Shared password by other successfully retrived",
    });
  } catch (error) {
    console.error("Error in gettting password", error);
    return res.status(500).json({ error: "Internal server error" });
  }
};

export const removeSharedPasswordWithOther = async (req, res) => {
  const { shared_id } = req.body;

  try {
    if (!shared_id) {
      return res.status(400).json({
        message: "shared_id is required",
      });
    }

    const [result] = await pool.query(
      `DELETE FROM shared_passwords
       WHERE share_id = ?`,
      [shared_id],
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({
        message: "Shared password not found",
      });
    }

    return res.status(200).json({
      message: "Shared password deleted successfully",
      data: {
        shared_id,
        affectedRows: result.affectedRows,
      },
    });
  } catch (error) {
    console.error("Error in removing shared password:", error);

    return res.status(500).json({
      message: "Internal server error",
    });
  }
};

export const requestPasswordTransfer = async (req, res) => {
  const requesterUserId = req.user.user_id;
  const { password_id } = req.body;

  if (!password_id) {
    return res.status(400).json({
      success: false,
      message: "password_id is required",
    });
  }

  try {
    await pool.query(`CALL create_password_transfer_request(?, ?)`, [
      password_id,
      requesterUserId,
    ]);

    return res.status(201).json({
      success: true,
      message: "Transfer request sent successfully",
    });
  } catch (error) {
    console.error("Request password transfer error:", error);

    return res.status(400).json({
      success: false,
      message: error.sqlMessage || "Failed to send transfer request",
    });
  }
};

export const getPasswordTransferRequests = async (req, res) => {
  const ownerUserId = req.user.user_id;

  try {
    const [result] = await pool.query(
      `CALL get_password_transfer_requests(?)`,
      [ownerUserId],
    );

    return res.status(200).json({
      success: true,
      data: result[0],
    });
  } catch (error) {
    console.error("Get transfer requests error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to fetch transfer requests",
    });
  }
};

export const approvePasswordTransfer = async (req, res) => {
  const ownerUserId = req.user.user_id;
  const { requestId } = req.params;

  try {
    await pool.query(`CALL approve_password_transfer(?, ?)`, [
      requestId,
      ownerUserId,
    ]);

    return res.status(200).json({
      success: true,
      message: "Password ownership transferred successfully",
    });
  } catch (error) {
    console.error("Approve transfer error:", error);

    return res.status(400).json({
      success: false,
      message: error.sqlMessage || "Failed to approve transfer request",
    });
  }
};

export const rejectPasswordTransfer = async (req, res) => {
  const ownerUserId = req.user.user_id;
  const { requestId } = req.params;

  try {
    await pool.query(`CALL reject_password_transfer(?, ?)`, [
      requestId,
      ownerUserId,
    ]);

    return res.status(200).json({
      success: true,
      message: "Transfer request rejected successfully",
    });
  } catch (error) {
    console.error("Reject transfer error:", error);

    return res.status(400).json({
      success: false,
      message: error.sqlMessage || "Failed to reject transfer request",
    });
  }
};



export const getAllPasswordByUrlAndSearch = async (req, res) => {
  try {
    const userId = req.user.user_id;
    const { title, url } = req.query;

    // Convert frontend URL into base URL
    const baseUrl = url?.trim()
      ? normalizeBaseUrl(url)
      : null;

    if (url?.trim() && !baseUrl) {
      return res.status(400).json({
        success: false,
        message: "Invalid URL provided.",
      });
    }

    const [result] = await pool.query(
      "CALL sp_GetAllPasswords(?, ?, ?)",
      [
        userId,
        title?.trim() || null,
        baseUrl,
      ]
    );

    const data = result[0] || [];

    const decrypted = data.map((row) => ({
      ...row,
      password: decryptPassword(row.password),
    }));

    return res.status(200).json({
      success: true,
      message: "Passwords fetched successfully.",
      total: decrypted.length,
      data: decrypted,
    });

  } catch (error) {
    console.error("Get Password Error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to fetch passwords.",
    });
  }
};