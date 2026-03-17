var express = require("express");
var router = express.Router();
let userController = require("../controllers/users");
let {
  RegisterValidator,
  validationResult,
} = require("../utils/validatorHandler");
let { CheckLogin } = require("../utils/authHandler");
let jwt = require("jsonwebtoken");
let fs = require("fs");
let bcrypt = require("bcrypt");

// Đọc khóa riêng RSA cho signing token
const privateKey = fs.readFileSync("./private.pem", "utf8");

router.post(
  "/register",
  RegisterValidator,
  validationResult,
  async function (req, res, next) {
    try {
      let newItem = await userController.CreateAnUser(
        req.body.username,
        req.body.password,
        req.body.email,
        "69af870aaa71c433fa8dda8e",
      );
      res.send(newItem);
    } catch (err) {
      res.status(400).send({ message: err.message });
    }
  },
);
router.post("/login", async function (req, res, next) {
  try {
    let { username, password } = req.body;
    let result = await userController.FindUserByUsername(username);
    if (!result) {
      res.status(403).send("sai thong tin dang nhap");
      return;
    }
    if (result.lockTime > Date.now()) {
      res.status(404).send("ban dang bi ban");
      return;
    }
    result = await userController.CompareLogin(result, password);
    if (!result) {
      res.status(403).send("sai thong tin dang nhap");
      return;
    }
    // Sign token với RS256 dùng private key
    let token = jwt.sign(
      {
        id: result._id,
      },
      privateKey,
      {
        expiresIn: "1d",
        algorithm: "RS256",
      },
    );
    res.cookie("LOGIN_NNPTUD_S3", token, {
      maxAge: 24 * 60 * 60 * 1000,
      httpOnly: true,
    });
    res.send(token);
  } catch (err) {
    res.status(400).send({ message: err.message });
  }
});
router.get("/me", CheckLogin, function (req, res, next) {
  let user = req.user;
  res.send(user);
});
router.post("/logout", CheckLogin, function (req, res, next) {
  res.cookie("LOGIN_NNPTUD_S3", "", {
    maxAge: 0,
    httpOnly: true,
  });
  res.send("da logout ");
});

// Route changepassword - yêu cầu đăng nhập
router.post("/changepassword", CheckLogin, async function (req, res, next) {
  try {
    let { oldpassword, newpassword } = req.body;
    let userId = req.user._id;

    // Validate oldpassword
    if (!oldpassword) {
      res.status(400).send({ message: "oldpassword là bắt buộc" });
      return;
    }

    // Validate newpassword
    if (!newpassword) {
      res.status(400).send({ message: "newpassword là bắt buộc" });
      return;
    }
    if (newpassword.length < 6) {
      res.status(400).send({ message: "newpassword phải có ít nhất 6 ký tự" });
      return;
    }
    if (oldpassword === newpassword) {
      res
        .status(400)
        .send({ message: "newpassword không được trùng với oldpassword" });
      return;
    }

    // Lấy user từ database
    let user = await userController.GetUserById(userId);
    if (!user) {
      res.status(404).send({ message: "User không tìm thấy" });
      return;
    }

    // Verify oldpassword
    if (!bcrypt.compareSync(oldpassword, user.password)) {
      res.status(403).send({ message: "oldpassword không chính xác" });
      return;
    }

    // Hash newpassword và lưu
    user.password = bcrypt.hashSync(newpassword, 10);
    await user.save();

    res.send({ message: "Đổi mật khẩu thành công" });
  } catch (err) {
    res.status(400).send({ message: err.message });
  }
});

module.exports = router;
