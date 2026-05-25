# 🔥 Firebase Setup Guide

## 🚨 **Current Issue**
Your app is using demo Firebase credentials, which is why OTP verification is failing.

## 🛠️ **Step-by-Step Fix**

### **Step 1: Create Firebase Project**
1. Go to [Firebase Console](https://console.firebase.google.com/)
2. Click "Create a project"
3. Enter project name: "CEG Connect"
4. Enable Google Analytics (optional)
5. Click "Create project"

### **Step 2: Enable Authentication**
1. In Firebase Console → Authentication
2. Click "Get started"
3. Go to "Sign-in method" tab
4. Enable "Email/Password" provider
5. Save changes

### **Step 3: Get Web App Configuration**
1. In Firebase Console → Project Settings (gear icon)
2. Scroll down to "Your apps" section
3. Click "Add app" → Web app (</>) icon
4. App nickname: "CEG Connect Web"
5. Copy the config object

### **Step 4: Create Environment File**
Create `frontend/.env` file with your actual Firebase config:

```env
# Firebase Configuration
VITE_FIREBASE_API_KEY=your_actual_api_key_here
VITE_FIREBASE_AUTH_DOMAIN=your_project_id.firebaseapp.com
VITE_FIREBASE_PROJECT_ID=your_project_id
VITE_FIREBASE_STORAGE_BUCKET=your_project_id.appspot.com
VITE_FIREBASE_MESSAGING_SENDER_ID=your_sender_id
VITE_FIREBASE_APP_ID=your_app_id

# Backend API URL
VITE_API_URL=http://localhost:5000
```

### **Step 5: Update Backend Firebase Config**
Create `backend/.env` file:

```env
# Firebase Admin SDK
FIREBASE_PROJECT_ID=your_project_id
FIREBASE_CLIENT_EMAIL=your_service_account_email
FIREBASE_PRIVATE_KEY=your_private_key

# Gmail Configuration
GMAIL_USER=your_gmail@gmail.com
GMAIL_APP_PASSWORD=your_app_password
```

### **Step 6: Get Firebase Admin SDK Credentials**
1. In Firebase Console → Project Settings → Service accounts
2. Click "Generate new private key"
3. Download the JSON file
4. Extract the values for your backend `.env`

## 🧪 **Test the Fix**

### **Step 1: Restart Both Servers**
```powershell
# Stop both servers (Ctrl+C)
# Restart backend
cd backend
npm start

# Restart frontend (in new terminal)
cd frontend
npm run dev
```

### **Step 2: Test OTP Flow**
1. Go to login page
2. Enter email
3. Click "Send OTP"
4. Check browser console - should see no Firebase errors
5. Enter OTP and verify

## ✅ **Expected Results**

After fixing Firebase config:
- ✅ No more "auth/api-key-not-valid" errors
- ✅ OTP verification should work
- ✅ User should be able to sign in successfully

## 🆘 **If You Need Help**

1. **Firebase Console**: Make sure you're in the right project
2. **Environment Variables**: Make sure `.env` files are in the right folders
3. **Server Restart**: Always restart both servers after changing config
4. **Browser Cache**: Clear browser cache if needed

## 📞 **Quick Test Commands**

```powershell
# Check if environment variables are loaded
echo $env:VITE_FIREBASE_API_KEY

# Test Firebase connection
# Should not show "demo-api-key" in browser console
```

