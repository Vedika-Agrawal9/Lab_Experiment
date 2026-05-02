//authentication system (Student Portal)
//Implement authentication using Express, mongodb,jwt and bcrypt

//POST/registerUser Register a new user with a hashed password
//POST/login authenticate user and return a jwt token 
//GET/profile protected route to return user profile data
//POST/logout invalidate jwt (optional, can be handle on client side)

const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
let users = require("./users");

const app = express();
app.use(express.json());
app.post("/registerUser", async (req, res) => {
  const { name, email, password } = req.body;
  const hashed = await bcrypt.hash(password, 10);
  users.push({ name, email, password: hashed });
  res.send("User Registered");
});
app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const user = users.find(u => u.email === email);
  if (!user) return res.send("Invalid");

  const match = await bcrypt.compare(password, user.password);
  if (!match) return res.send("Invalid");

  const token = jwt.sign({ email: user.email }, "secretKey", { expiresIn: "1h" });
  res.json({ token });
});
function auth(req, res, next) {
  const token = req.header("Authorization")?.replace("Bearer ", "");
  if (!token) return res.status(401).send("No token");

  try {
    const decoded = jwt.verify(token, "secretKey");
    req.user = decoded.email;
    next();
  } catch {
    res.status(401).send("Invalid token");
  }
}
app.get("/profile", auth, (req, res) => {
  const user = users.find(u => u.email === req.user);
  res.json({ name: user.name, email: user.email });
});

// Logout (optional)
app.post("/logout", (req, res) => {
  res.send("Logout handled on client side");
});

app.listen(5000, () => console.log("Server running"));

