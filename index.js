import express from 'express';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';

const app = express();
app.use(express.json());

let users = [];

const ACCESS_SECRET = "my-access-secret-key";
const REFRESH_SECRET = "my-refresh-token-key"; // hardcoding

app.post('/register', async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: "Email and password are required!" });
    }
    const exUser = users.find(u => u.email === email);

    if (exUser) {
        return res.status(400).json({ error: "User already exists" });
    }

    const hashedPass = await bcrypt.hash(password, 12);

    const user = { email, password: hashedPass };
    users.push(user);

    res.status(201).json({ message: "User registered" });
});

app.post('/login', async (req, res) => {
    const { email, password } = req.body;
    const user = users.find(u => u.email === email);
    if (!user) {
        return res.status(400).json({ error: "Inavalid creds" });
    }
    const validPass = await bcrypt.compare(password, user.password);

    if (!validPass) return res.status(400).json({ error: "Invalid credentials" });

    const accessToken = jwt.sign({ email }, ACCESS_SECRET, { expiresIn: '1m' });
    const refreshToken = jwt.sign({ email }, REFRESH_SECRET, { expiresIn: '7d' });

    user.refreshToken = refreshToken;
    res.json({ accessToken, refreshToken });
});

app.post('/refresh-token', async (req, res) => {
    const { refreshToken } = req.body;
    if (!refreshToken) {
        return res.status(400).json({ error: "Refresh token required" });
    }
    const user = users.find(u => u.refreshToken === refreshToken);

    if (!user) {
        return res.status(400).json({ error: "Invalid Refresh Token" });
    }
    jwt.verify(refreshToken, REFRESH_SECRET, (err, decoded) => {
        if (err) {
            return res.status(400).json({ error: "Token expired or invalid" });
        }
        const accessToken = jwt.sign(
            { email: decoded.email },
            ACCESS_SECRET,
            { expiresIn: '1m' }
        );
        res.json({ accessToken });
    });
});

console.log("before listen");
app.listen(3005);
console.log("Server is running on port 3005");


// Requirements
// ● Build 3 endpoints:
// ○ POST / register
// ○ POST / login
// ○ POST / refresh - token
// ● Store users in DB.
// ● Generate:
// ○ Access token(expires in 1 minute)
// ○ Refresh token(expires in 7 days)
// ● When the access token expires, the user calls / refresh - token to get a new one.


// {
//     "accessToken": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJlbWFpbCI6ImFkaXR5YUBnbWFpbC5jb24iLCJpYXQiOjE3NzE0ODc5ODgsImV4cCI6MTc3MTQ4ODA0OH0.TLH2Prx9lzV-16RK4L-rMrENLpVSBNmMD8OdwU2uHNg",
//     "refreshToken": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJlbWFpbCI6ImFkaXR5YUBnbWFpbC5jb24iLCJpYXQiOjE3NzE0ODc5ODgsImV4cCI6MTc3MjA5Mjc4OH0.wyj7snLELDEVQMwyOtGBrzLbvK_IGtlRxKllaTtNeeY"
// }