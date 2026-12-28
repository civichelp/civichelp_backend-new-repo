require("dotenv").config();

const express = require("express");
const cors = require("cors");
const fs = require("fs");
const path = require("path");

const {
  MongoClient,
  ServerApiVersion,
  ObjectId,
} = require("mongodb");

const {
  initializeApp,
  cert,
  getApps,
} = require("firebase-admin/app");

const { getAuth } = require("firebase-admin/auth");

const app = express();
const PORT = process.env.PORT || 3000;

// ==================== MIDDLEWARE ====================

app.use(cors());
app.use(express.json({ limit: "1mb" }));

// ==================== MONGODB ====================

const uri =
  process.env.MONGODB_URI ||
  `mongodb+srv://${encodeURIComponent(
    process.env.DB_USER || ""
  )}:${encodeURIComponent(
    process.env.DB_PASS || ""
  )}@cluster0.oarqmbb.mongodb.net/?retryWrites=true&w=majority`;

const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

const db = client.db("CivicHelp");

const usersCollection = db.collection("users");
const complaintsCollection = db.collection("complaints");
const notificationsCollection = db.collection("notifications");
const categoriesCollection = db.collection("categories");

// ==================== FIREBASE ADMIN ====================

const serviceAccountPath = path.join(
  __dirname,
  "firebase-admin-service-key.json"
);

if (!fs.existsSync(serviceAccountPath)) {
  throw new Error("firebase-admin-service-key.json file not found");
}

if (!getApps().length) {
  initializeApp({
    credential: cert(require(serviceAccountPath)),
  });
}

const firebaseAuth = getAuth();

// ==================== HELPERS ====================

const sendError = (res, status, message) =>
  res.status(status).json({
    success: false,
    message,
  });

// Owner IDs
const ownerIds = (req) => [
  req.decoded.uid,
  req.currentUser._id,
];

// Check complaint owner
const isOwnerOf = (doc, req) =>
  ownerIds(req).some(
    (id) => String(id) === String(doc.userId)
  );

// ==================== IMAGE URL VALIDATION ====================

const isValidImageURL = (value) => {
  if (typeof value !== "string" || !value.trim()) {
    return false;
  }

  try {
    const url = new URL(value.trim());

    return (
      url.protocol === "https:" &&
      Boolean(url.hostname) &&
      !url.username &&
      !url.password
    );
  } catch {
    return false;
  }
};

// ==================== MIDDLEWARES ====================

// Verify Firebase token
const verifyToken = async (req, res, next) => {
  try {
    const header = req.headers.authorization;

    if (!header || !header.startsWith("Bearer ")) {
      return sendError(res, 401, "Unauthorized access");
    }

    req.decoded = await firebaseAuth.verifyIdToken(
      header.split(" ")[1]
    );

    next();
  } catch (error) {
    console.error("Token error:", error.message);

    sendError(res, 401, "Invalid or expired token");
  }
};

// Find or create user
const findOrCreateUser = async (decoded, profile = {}) => {
  const {
    uid,
    email,
    name,
    picture,
    email_verified,
  } = decoded;

  let user = await usersCollection.findOne({
    firebaseUid: uid,
  });

  if (user) return user;

  if (email) {
    const oldUser = await usersCollection.findOne({
      email,
      firebaseUid: { $exists: false },
    });

    if (
      oldUser &&
      (email_verified || oldUser.role === "citizen")
    ) {
      await usersCollection.updateOne(
        { _id: oldUser._id },
        {
          $set: {
            firebaseUid: uid,
          },
        }
      );

      return {
        ...oldUser,
        firebaseUid: uid,
      };
    }
  }

  await usersCollection.updateOne(
    { firebaseUid: uid },
    {
      $setOnInsert: {
        name: profile.name || name || "",
        email: email || "",
        photoURL: profile.photoURL || picture || "",
        role: "citizen",
        createdAt: new Date(),
        updatedAt: new Date(),
      },
    },
    { upsert: true }
  );

  return usersCollection.findOne({
    firebaseUid: uid,
  });
};

// Get current user
const getCurrentUser = async (req, res, next) => {
  try {
    req.currentUser = await findOrCreateUser(req.decoded);

    next();
  } catch (error) {
    console.error("Get current user error:", error);

    sendError(res, 500, "Failed to get user information");
  }
};

const auth = [
  verifyToken,
  getCurrentUser,
];

// Verify role
const verifyRole = (...roles) => (req, res, next) => {
  if (!roles.includes(req.currentUser?.role)) {
    return sendError(res, 403, "Access denied");
  }

  next();
};

// ==================== BASIC ROUTES ====================

app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "CivicHelp Backend is Running",
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    message: "CivicHelp API is healthy",
  });
});

// ==================== USERS ====================

// Create user
app.post("/api/users", verifyToken, async (req, res) => {
  try {
    const user = await findOrCreateUser(
      req.decoded,
      req.body || {}
    );

    res.json({
      success: true,
      user,
    });
  } catch (error) {
    console.error("Create user error:", error);

    sendError(res, 500, "Failed to create user");
  }
});

// Get current user
app.get("/api/users/me", auth, (req, res) => {
  res.json({
    success: true,
    user: req.currentUser,
  });
});

// Update profile
app.put("/api/users/me", auth, async (req, res) => {
  try {
    const { name, photoURL } = req.body || {};

    const updateData = {
      updatedAt: new Date(),
    };

    if (typeof name === "string") {
      updateData.name = name;
    }

    if (typeof photoURL === "string") {
      updateData.photoURL = photoURL;
    }

    await usersCollection.updateOne(
      { _id: req.currentUser._id },
      { $set: updateData }
    );

    res.json({
      success: true,
      user: {
        ...req.currentUser,
        ...updateData,
      },
    });
  } catch (error) {
    console.error("Update user error:", error);

    sendError(res, 500, "Failed to update profile");
  }
});

// ==================== COMPLAINTS ====================

// Submit complaint
app.post(
  "/api/complaints",
  auth,
  verifyRole("citizen"),
  async (req, res) => {
    try {
      const {
        title,
        category,
        description,
        location,
        imageURL,
      } = req.body || {};

      const required = [
        title,
        category,
        description,
        location,
      ];

      if (
        required.some(
          (v) => typeof v !== "string" || !v.trim()
        )
      ) {
        return sendError(
          res,
          400,
          "All required fields must be filled"
        );
      }

      // Image URL validation
      const cleanImageURL =
        typeof imageURL === "string"
          ? imageURL.trim()
          : "";

      if (
        cleanImageURL &&
        !isValidImageURL(cleanImageURL)
      ) {
        return sendError(
          res,
          400,
          "Please provide a valid HTTPS image URL"
        );
      }

      const complaint = {
        title: title.trim(),
        category: category.trim(),
        description: description.trim(),
        location: location.trim(),

        imageURL: cleanImageURL,

        userId: req.decoded.uid,
        userEmail: req.decoded.email || "",

        status: "Submitted",

        progressUpdates: [],

        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const result = await complaintsCollection.insertOne(
        complaint
      );

      res.status(201).json({
        success: true,
        message: "Complaint submitted successfully",
        complaint: {
          ...complaint,
          _id: result.insertedId,
        },
      });
    } catch (error) {
      console.error("Submit complaint error:", error);

      sendError(res, 500, "Failed to submit complaint");
    }
  }
);

// Get citizen's own complaints
app.get("/api/complaints/my", auth, async (req, res) => {
  try {
    const complaints = await complaintsCollection
      .find({
        userId: { $in: ownerIds(req) },
      })
      .sort({ createdAt: -1 })
      .toArray();

    res.json({
      success: true,
      complaints,
    });
  } catch (error) {
    console.error("My complaints error:", error);

    sendError(res, 500, "Failed to load complaints");
  }
});

// Get all complaints for map
app.get("/api/complaints/map", auth, async (req, res) => {
  try {
    const complaints = await complaintsCollection
      .find({})
      .project({
        title: 1,
        category: 1,
        location: 1,
        status: 1,
        createdAt: 1,
      })
      .sort({ createdAt: -1 })
      .toArray();

    res.json({
      success: true,
      complaints,
    });
  } catch (error) {
    console.error("Map error:", error);

    sendError(res, 500, "Failed to load map complaints");
  }
});

// ==================== PUBLIC CATEGORIES ====================

// Get all categories for Citizens
app.get("/api/categories", async (req, res) => {
  try {
    const categories = await categoriesCollection
      .find({})
      .sort({ name: 1 })
      .toArray();

    res.json({
      success: true,
      categories,
    });
  } catch (error) {
    console.error("Get public categories error:", error);
    sendError(res, 500, "Failed to load categories");
  }
});

// ==================== GET SINGLE COMPLAINT ====================

// Get single complaint
app.get("/api/complaints/:id", auth, async (req, res) => {
  try {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return sendError(res, 400, "Invalid complaint ID");
    }

    const complaint = await complaintsCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!complaint) {
      return sendError(res, 404, "Complaint not found");
    }

    if (!isOwnerOf(complaint, req)) {
      return sendError(res, 403, "Access denied");
    }

    res.json({
      success: true,
      complaint,
    });
  } catch (error) {
    console.error("Get complaint error:", error);

    sendError(res, 500, "Failed to get complaint");
  }
});

// Delete citizen's own complaint
app.delete(
  "/api/complaints/:id",
  auth,
  verifyRole("citizen"),
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return sendError(res, 400, "Invalid complaint ID");
      }

      const result = await complaintsCollection.deleteOne({
        _id: new ObjectId(id),
        userId: { $in: ownerIds(req) },
      });

      if (!result.deletedCount) {
        return sendError(
          res,
          404,
          "Complaint not found or not yours"
        );
      }

      await notificationsCollection.deleteMany({
        complaintId: id,
      });

      res.json({
        success: true,
        message: "Complaint deleted successfully",
      });
    } catch (error) {
      console.error("Delete error:", error);

      sendError(res, 500, "Failed to delete complaint");
    }
  }
);

// ==================== NOTIFICATIONS ====================

// Get notifications
app.get("/api/notifications", auth, async (req, res) => {
  try {
    const notifications = await notificationsCollection
      .find({
        userId: { $in: ownerIds(req) },
      })
      .sort({ createdAt: -1 })
      .toArray();

    res.json({
      success: true,
      notifications,
    });
  } catch (error) {
    console.error("Notification error:", error);

    sendError(res, 500, "Failed to load notifications");
  }
});

// Mark notification as read
app.patch(
  "/api/notifications/:id/read",
  auth,
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!ObjectId.isValid(id)) {
        return sendError(res, 400, "Invalid notification ID");
      }

      const result = await notificationsCollection.updateOne(
        {
          _id: new ObjectId(id),
          userId: { $in: ownerIds(req) },
        },
        {
          $set: {
            isRead: true,
            updatedAt: new Date(),
          },
        }
      );

      if (!result.matchedCount) {
        return sendError(res, 404, "Notification not found");
      }

      res.json({
        success: true,
        message: "Notification marked as read",
      });
    } catch (error) {
      console.error("Read notification error:", error);

      sendError(res, 500, "Failed to update notification");
    }
  }
);

// ==================== 404 & ERROR ====================

app.use((req, res) => {
  sendError(
    res,
    404,
    `Route not found: ${req.method} ${req.originalUrl}`
  );
});

app.use((error, req, res, next) => {
  console.error("Server error:", error);

  sendError(
    res,
    error.status || 500,
    "Internal server error"
  );
});

// ==================== START SERVER ====================

const run = async () => {
  try {
    await client.connect();

    console.log("MongoDB Connected");

    try {
      await usersCollection.createIndex(
        { firebaseUid: 1 },
        { unique: true }
      );

      await complaintsCollection.createIndex({
        userId: 1,
        createdAt: -1,
      });

      await notificationsCollection.createIndex({
        userId: 1,
        createdAt: -1,
      });
    } catch (error) {
      console.warn("Index warning:", error.message);
    }

    app.listen(PORT, () => {
      console.log(
        `CivicHelp Backend running on port ${PORT}`
      );
    });
  } catch (error) {
    console.error("Server startup error:", error);

    process.exit(1);
  }
};

run();