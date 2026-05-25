# Simple Firebase Setup Guide

## What You're Looking At

You're on the Google sign-in configuration page. **You don't need this!** 

You're building an Email/OTP login system, not Google sign-in.

## What to Do

### ❌ Don't Fill Google Sign-in Page
- Click **"Cancel"** button
- Close this page

### ✅ Instead, Do This:

## Step 1: Enable Email/Password Authentication

1. In Firebase Console, look at the **left sidebar**
2. Click **"Authentication"** 
3. You'll see a "Get Started" button - click it
4. You'll see tabs at the top: "Users", "Sign-in method", etc.
5. Click the **"Sign-in method"** tab
6. You'll see a list of providers
7. Find **"Email/Password"** in the list
8. Click on **"Email/Password"**
9. Toggle the **"Enable"** switch to ON
10. Click **"Save"**

✅ Done! Authentication enabled.

## Step 2: Create Firestore Database

1. In Firebase Console, look at the **left sidebar**
2. Click **"Firestore Database"**
3. You'll see a "Create database" button - click it
4. Select **"Start in production mode"**
5. Click **"Next"**
6. Choose a location (pick closest to your country)
7. Click **"Enable"**
8. Wait a few seconds for database to be created

✅ Done! Firestore database created.

## Step 3: Restart Frontend

Open a PowerShell terminal and run:
```powershell
cd "c:\Users\USER\Desktop\ceg connect\frontend"
npm run dev
```

## Step 4: Test

1. Open browser: http://localhost:3000 or http://localhost:5173
2. Enter email
3. Click "Send OTP"
4. Check Gmail for code
5. Enter code and log in!

---

## Summary

**You're building:**
- Email + OTP login ✅
- Custom authentication ✅

**You're NOT building:**
- Google Sign-in ❌

**So you DON'T need:**
- Web Client ID
- Web Client Secret
- SHA-1 fingerprints
- Any of that Google sign-in stuff

Just enable Email/Password and create Firestore database. That's it!
