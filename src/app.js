
import express from "express";
import cookieParser from "cookie-parser";
import cors from "cors";

// Routers / controllers
import authRouter from "./router/auth.js";
import userRouter from "./router/user.js";
import passwordRouter from "./router/credential.js";
import useCategoriesRouter from "./router/categories.js";
import useRoles from "./router/roles.js";

const app = express();
app.use(express.json());
app.use(cookieParser());

// CORS configuration
const corsOptions = {
  origin: "http://192.168.10.211:8081",
  credentials: true,
  methods: ['GET','POST','PUT','DELETE','PATCH','OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With']
};

app.use(cors(corsOptions));

// Simple test routes
app.get("/", (req, res) => res.send("hello world"));
app.get("/api/test", (req, res) => res.status(200).json({ message: "API is working properly" }));

// API routes
app.use("/api/auth", authRouter);
app.use("/api", userRouter);
app.use("/api", passwordRouter);
app.use("/api", useCategoriesRouter);
app.use("/api", useRoles);

// Start server
const PORT = process.env.PORT || 8080;  // ← CHANGE TO 8080 (MATCH IIS PROXY)
app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});