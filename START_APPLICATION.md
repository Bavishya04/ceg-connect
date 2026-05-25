# How to Start CEG Connect Application

## Current Status
❌ Backend is not running (that's why you get "Network error")
❌ Frontend needs Firebase configuration

## Quick Start Steps

### Step 1: Get Firebase Web SDK Keys

1. Go to: https://console.firebase.google.com/
2. Select project: **campus-connect-otp**
3. Click **gear icon** → **Project Settings**
4. Scroll down to **"Your apps"** section
5. Click **Web icon** (`</>`)
6. Click **"Register app"** (if you haven't already)
7. App nickname: **"ceg-connect"**
8. Click **Register app**
9. You'll see Firebase configuration like this:

```javascript
const firebaseConfig = {
  apiKey: "AIzaSyXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
  authDomain: "campus-connect-otp.firebaseapp.com",
  projectId: "campus-connect-otp",
  storageBucket: "campus-connect-otp.appspot.com",
  messagingSenderId: "123456789012",
  appId: "1:123456789012:web:abcdef123456"
};
```

### Step 2: Update frontend/.env

Open the file `frontend\.env` and replace the placeholders with values from Step 1:

```env
VITE_FIREBASE_API_KEY=AIzaSyXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
VITE_FIREBASE_AUTH_DOMAIN=campus-connect-otp.firebaseapp.com
VITE_FIREBASE_PROJECT_ID=campus-connect-otp
VITE_FIREBASE_STORAGE_BUCKET=campus-connect-otp.appspot.com
VITE_FIREBASE_MESSAGING_SENDER_ID=123456789012
VITE_FIREBASE_APP_ID=1:123456789012:web:abcdef123456
```

### Step 3: Enable Firebase Services

In Firebase Console, enable these services:

#### 3.1 Authentication
- Go to: **Authentication** → **Sign-in method**
- Click **Email/Password**
- Toggle **Enable**
- Click **Save**

#### 3.2 Firestore Database
- Go to: **Firestore Database**
- Click **Create database**
- Select **Production mode**
- Choose your location (closest to you)
- Click **Enable**

#### 3.3 Storage (Optional - for later)
- Go to: **Storage**
- Click **Get started**
- Select **Production mode**
- Click **Next** → **Done**

### Step 4: Get Gmail App Password

1. Go to: https://myaccount.google.com/
2. Click **Security** tab
3. Enable **2-Step Verification** (if not already enabled)
4. Search for **"App passwords"** in the search bar
5. Select **Mail** from the dropdown
6. Select **Other** → type "CEG Connect"
7. Click **Generate**
8. Copy the 16-character password (looks like: `abcd efgh ijkl mnop`)

### Step 5: Configure Backend Gmail

Open `backend\.env` file and add your Gmail credentials:

```env
GMAIL_USER=your-email@gmail.com
GMAIL_APP_PASSWORD=abcd efgh ijkl mnop
```

### Step 6: Start Backend Server

Open **PowerShell Terminal 1** and run:

```powershell
cd "c:\Users\USER\Desktop\ceg connect\backend"
npm install
npm start
```

You should see:
```
Server running on port 5000
Firebase Admin initialized
```

### Step 7: Start Frontend Server

Open **PowerShell Terminal 2** (keep Terminal 1 running!) and run:

```powershell
cd "c:\Users\USER\Desktop\ceg connect\frontend"
npm install
npm run dev
```

You should see:
```
VITE v5.x.x  ready in xxx ms

➜  Local:   http://localhost:5173/
```

### Step 8: Test the Application

1. Open browser and go to: **http://localhost:5173**
2. You should see the login page
3. Enter any email (e.g., `test@gmail.com`)
4. Click **Send OTP**
5. Check your email for the OTP code
6. Enter the OTP to log in

## Troubleshooting

### "Network error" message?
- ✅ Make sure backend is running (Step 6)
- ✅ Check if backend is on port 5000

### "OTP not sending"?
- ✅ Check if Gmail app password is correct in `backend/.env`
- ✅ Make sure 2-Step Verification is enabled on Gmail
- ✅ Check backend console for error messages

### "Firebase error"?
- ✅ Make sure `frontend/.env` has correct Firebase config
- ✅ Restart frontend server after changing `.env`
- ✅ Check if Firestore and Authentication are enabled in Firebase Console

### Frontend showing blank page?
- ✅ Check browser console (F12) for errors
- ✅ Make sure frontend server is running
- ✅ Check if Firebase keys are correct

## Summary Checklist

Before starting, make sure you have:
- [ ] Firebase Web SDK config from Firebase Console
- [ ] `frontend/.env` configured with Firebase keys
- [ ] Authentication enabled in Firebase Console
- [ ] Firestore Database created in Firebase Console
- [ ] Gmail app password generated
- [ ] `backend/.env` configured with Gmail credentials
- [ ] Backend server running (Terminal 1)
- [ ] Frontend server running (Terminal 2)

## Need Help?

If you're stuck at any step, check:
1. Browser console (F12) for errors
2. Backend terminal for error messages
3. Frontend terminal for error messages
4. Firebase Console logs

Good luck! 🚀
