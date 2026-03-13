let jwt = require("jsonwebtoken");
let userController = require("../controllers/users");

function normalizeRoleName(roleName) {
  let value = String(roleName || "")
    .trim()
    .toUpperCase();
  if (value === "MODERATOR") return "MOD";
  return value;
}

module.exports = {
  checkLogin: function (req, res, next) {
    try {
      let token;
      if (req.cookies.token) {
        token = req.cookies.token;
      } else {
        let authorizationToken = req.headers.authorization;
        if (!authorizationToken || !authorizationToken.startsWith("Bearer ")) {
          res.status(403).send({
            message: "ban chua dang nhap",
          });
          return;
        }
        token = authorizationToken.split(" ")[1];
      }
      let result = jwt.verify(token, "HUTECH");
      if (result.exp > Date.now()) {
        req.userId = result.id;
        next();
      } else {
        res.status(403).send({
          message: "ban chua dang nhap",
        });
      }
    } catch (error) {
      res.status(403).send({
        message: "ban chua dang nhap",
      });
      return;
    }
  },
  checkRole: function (...requiredRole) {
    let normalizedRequiredRoles = requiredRole.map(normalizeRoleName);
    return async function (req, res, next) {
      try {
        let userId = req.userId;
        let getUser = await userController.FindByID(userId);
        if (!getUser || !getUser.role || !getUser.role.name) {
          return res.status(403).send({
            message: "ban khong co quyen",
          });
        }
        let roleName = normalizeRoleName(getUser.role.name);
        if (normalizedRequiredRoles.includes(roleName)) {
          return next();
        }
        res.status(403).send({
          message: "ban khong co quyen",
        });
      } catch (error) {
        res.status(403).send({
          message: "ban khong co quyen",
        });
      }
    };
  },
};
