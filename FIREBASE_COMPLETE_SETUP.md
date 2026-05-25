# Complete Firebase Setup Guide

## ✅ What You Have
From Firebase Console:
- **API Key**: `AIzaSyC0aEy8WijTjKLVYKxeMdd5P63G5UiVzQo`
- **Project ID**: `campus-connect-otp`
- **Project Number**: `100243086775`

## 🔧 Steps to Complete Setup

### Step 1: Get Firebase Web App Configuration

1. In Firebase Console, scroll down to **"Your apps"** section
2. Click the **Web icon** (`</>`) to add a web app
3. If you see an existing app, click on it
4. Look for the configuration object that looks like this:

```javascript
const firebaseConfig = {
  apiKey: "AIzaSyC0aEy8WijTjKLVYKxeMdd5P63G5UiVzQo",
  authDomain: "campus-connect-otp.firebaseapp.com",
  projectId: "campus-connect-otp",
  storageBucket: "campus-connect-otp.appspot.com",
  messagingSenderId: "100243086775",
  appId: "1:100243086775:web:xxxxxxxxxxxxx"
};
```

5. Copy the `appId` value

### Step 2: Enable Authentication

1. In Firebase Console, click **Authentication** (left sidebar)
2. Click **Get Started**
3. Click **Sign-in method** tab
4. Click **Email/Password**
5. Toggle **Enable** to ON
6. Click **Save**

### Step 3: Update `frontend/.env`

Edit `frontend/.env` and replace `your-app-id` with the actual `appId` from Step 1:

```env
VITE_FIREBASE_API_KEY=AIzaSyC0aEy8WijTjKLVYKxeMdd5P63G5UiVzQo
VITE_FIREBASE_AUTH_DOMAIN=campus-connect-otp.firebaseapp.com
VITE_FIREBASE_PROJECT_ID=campus-connect-otp
VITE_FIREBASE_STORAGE_BUCKET=campus-connect-otp.appspot.com
VITE_FIREBASE_MESSAGING_SENDER_ID=100243086775
VITE_FIREBASE_APP_ID=1:100243086775:web:xxxxx  <- REPLACE THIS
```

### Step 4: Restart Frontend

```powershell
# Stop frontend (Ctrl+C in frontend terminal)
# Then restart:
cd frontend
npm run dev
```

## ✅ What Will Work After Setup

Once you complete these steps:
- ✅ Login page will work
- ✅ OTP will send via backend (already working)
- ✅ Profile setup will save to Firebase
- ✅ All pages will load properly
- ✅ No more "User not authenticated" errors

## 🔍 Quick Check

After restarting frontend, check browser console for:
- ✅ "Firebase initialized successfully"
- ❌ No error messages about authentication

## 📝 Current Status

- ✅ Backend: Running on port 5000
- ✅ Gmail: Configured
- ✅ Firebase Backend: Configured
- ✅ Firebase API Key: `AIzaSyC0aEy8WijTjKLVYKxeMdd5P63G5UiVzQo`
- ⚠️ Authentication: Need to enable in Firebase Console
- ⚠️ App ID: Need to get from Firebase Console
- ⚠️ Frontend: Needs to be restarted after updating `.env`

## 🚀 Next Steps

1. Get `appId` from Firebase Console
2. Add it to `frontend/.env`
3. Enable Authentication in Firebase Console
4. Restart frontend server
5. Test login and profile setup
