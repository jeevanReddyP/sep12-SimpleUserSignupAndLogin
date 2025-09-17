const express = require("express");
const { signup, login } = require("../controllers/auth.controller");
const authMiddleware = require("../middleware/auth.Middleware");

const router = express.Router();

router.post("/signup", signup);
router.post("/login", login);
router.get("/me", authMiddleware, (req, res) => {
  res.json({ user: req.user });
});

module.exports = router;
