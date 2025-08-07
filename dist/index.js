import dotenv from "dotenv";
import express from "express";
import cors from "cors";
import bcrypt from "bcrypt";
import { MongoClient } from "mongodb";
dotenv.config();
const app = express();
const port = process.env.PORT || 5000;
// Middleware
app.use(cors());
app.use(express.json());
// MongoDB Connection
const uri = process.env.MONGODB_URI;
if (!uri) {
    console.error("Error: MONGODB_URI is not defined in .env file");
    process.exit(1);
}
const client = new MongoClient(uri);
async function run() {
    try {
        await client.connect();
        console.log("Connected to MongoDB");
        const db = client.db("authentication");
        const users = db.collection("users");
        // ✅ Register Route
        app.post("/api/v1/register", async (req, res) => {
            try {
                const { username, email, password } = req.body;
                // Basic validation
                if (!username || !email || !password) {
                    return res.status(400).json({ error: "Missing required fields" });
                }
                // Check if user already exists
                const existingUser = await users.findOne({ email });
                if (existingUser) {
                    return res.status(400).json({ error: "User already exists!" });
                }
                // Hash password
                const hashedPassword = await bcrypt.hash(password, 10);
                // Save user
                await users.insertOne({
                    username,
                    email,
                    password: hashedPassword,
                    role: "user",
                });
                res.status(201).json({ success: true, message: "User registered" });
            }
            catch (error) {
                console.error("Registration error:", error);
                res.status(500).json({ error: "Internal server error" });
            }
        });
        // ✅ Login Route (NextAuth compatible)
        app.post("/api/v1/login", async (req, res) => {
            try {
                const { email, password } = req.body;
                if (!email || !password) {
                    return res.status(400).json({ error: "Email and password are required" });
                }
                // Find user
                const user = await users.findOne({ email });
                if (!user) {
                    return res.status(401).json({ error: "Invalid credentials" });
                }
                // Verify password
                const isValid = await bcrypt.compare(password, user.password);
                if (!isValid) {
                    return res.status(401).json({ error: "Invalid credentials" });
                }
                // Return user info
                return res.json({
                    id: user._id.toString(),
                    name: user.username,
                    email: user.email,
                    role: user.role,
                });
            }
            catch (error) {
                console.error("Login error:", error);
                res.status(500).json({ error: "Internal server error" });
            }
        });
        // ✅ Health check
        app.get("/", (req, res) => {
            res.json({ message: "Auth server running", time: new Date() });
        });
        app.listen(port, () => {
            console.log(`✅ Auth server running at http://localhost:${port}`);
        });
    }
    catch (err) {
        console.error("Failed to connect to MongoDB:", err);
        process.exit(1);
    }
}
run();
