# 🚀 Quick Fix Guide for CEG Connect Issues

## Issues Identified:
1. **View Posts shows empty page** - Firebase not configured
2. **Can't post to Firebase** - Missing Firebase credentials  
3. **Group chat not working with multiple persons** - Backend not running

## 🔧 **Step 1: Fix Firebase Configuration**

### Create `frontend/.env` file:
```env
VITE_FIREBASE_API_KEY=your-actual-api-key
VITE_FIREBASE_AUTH_DOMAIN=campus-connect-otp.firebaseapp.com
VITE_FIREBASE_PROJECT_ID=campus-connect-otp
VITE_FIREBASE_STORAGE_BUCKET=campus-connect-otp.appspot.com
VITE_FIREBASE_MESSAGING_SENDER_ID=your-messaging-sender-id
VITE_FIREBASE_APP_ID=your-app-id
```

### Create `backend/.env` file:
```env
FIREBASE_PROJECT_ID=campus-connect-otp
FIREBASE_CLIENT_EMAIL=firebase-adminsdk-fbsvc@campus-connect-otp.iam.gserviceaccount.com
FIREBASE_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\nYOUR_PRIVATE_KEY_HERE\n-----END PRIVATE KEY-----\n"
GMAIL_USER=your-email@gmail.com
GMAIL_APP_PASSWORD=your-16-character-app-password
PORT=5000
NODE_ENV=development
FRONTEND_URL=http://localhost:5173
```

## 🔧 **Step 2: Get Firebase Credentials**

### For Frontend (.env):
1. Go to https://console.firebase.google.com/
2. Select project: **campus-connect-otp**
3. Click ⚙️ → **Project Settings**
4. Scroll to **Your apps** → Click **Web** icon
5. Register app: "ceg-connect"
6. Copy the config values to `frontend/.env`

### For Backend (.env):
1. In Firebase Console → **Project Settings** → **Service accounts**
2. Click **Generate new private key**
3. Download the JSON file
4. Copy values to `backend/.env`

## 🔧 **Step 3: Enable Firebase Services**

In Firebase Console:
1. **Authentication** → Enable Email/Password
2. **Firestore Database** → Create database (production mode)
3. **Storage** → Get started (production mode)

## 🔧 **Step 4: Test the Application**

### Terminal 1 (Backend):
```bash
cd backend
npm install
npm start
```

### Terminal 2 (Frontend):
```bash
cd frontend  
npm install
npm run dev
```

## 🧪 **Testing Steps**

### 1. Test View Posts:
- Go to Communities page
- Click "View Posts →" on any community
- Should show posts (or "No posts yet" message)

### 2. Test Posting:
- Go to a community you're following
- Click "What's on your mind?"
- Create a post with text/images
- Should save to Firebase

### 3. Test Group Chat:
- Create a group
- Have friends join (same WiFi network)
- Send messages
- All should see messages in real-time

## 🚨 **Common Issues & Solutions**

### "Firebase not initialized" error:
- Check `frontend/.env` has correct values
- Restart frontend server

### "Failed to create post" error:
- Check Firebase Storage is enabled
- Check user is following the community

### "Network error" in group chat:
- Check backend is running on correct IP
- Check all devices on same WiFi
- Check CORS settings in backend

## 📱 **For Multiple Users Testing**

1. **Your computer**: Run backend + frontend
2. **Friend's phone**: Open your Netlify URL
3. **Friend's laptop**: Open your Netlify URL  
4. **All join same group** and chat!

## ✅ **Success Indicators**

- ✅ View Posts shows community posts
- ✅ Can create posts with images
- ✅ Group chat works with multiple users
- ✅ Real-time updates work
- ✅ No Firebase errors in console
