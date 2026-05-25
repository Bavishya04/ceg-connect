# Firebase Debugging Guide

## The Problem
Profile data is not being saved to Firebase Firestore.

## What to Check

### 1. Open Browser Console (F12)
Look for these errors:
- `Firebase not initialized`
- `Permission denied`
- `Firestore not found`

### 2. Check Firebase Console Setup

#### A. Firestore Database
1. Go to Firebase Console → **Firestore Database**
2. If you see "Create database" button → **Click it**
3. Select **"Start in production mode"**
4. Choose a region
5. Click **"Enable"**

#### B. Storage Rules
1. Go to Firebase Console → **Storage**
2. Click **"Rules"** tab
3. Replace with:
```javascript
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /{allPaths=**} {
      allow read, write: if request.auth != null;
    }
  }
}
```
4. Click **"Publish"**

### 3. Test Profile Setup

1. Go to http://localhost:3001
2. Login with OTP
3. Fill profile form
4. Click "Complete Profile"
5. Check browser console for errors

### 4. Verify Data in Firebase

1. Go to Firebase Console → **Firestore Database**
2. Click **"Data"** tab
3. Look for a **"users"** collection
4. You should see your user document

## Common Issues

### Issue 1: "Firebase not initialized"
- Check `.env` file has correct Firebase config
- Restart frontend: `npm run dev`

### Issue 2: "Permission denied"
- Firestore rules are too restrictive
- Go to Firestore → Rules and set:
```javascript
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if request.auth != null;
    }
  }
}
```

### Issue 3: "Collection not found"
- Firestore database not created
- Follow step 2A above

## Quick Test

Add this to your browser console on the profile page:
```javascript
// Test Firebase connection
console.log('Auth:', window.firebase?.auth?.currentUser);
console.log('DB:', window.firebase?.firestore);
```

## Success Indicators

✅ You'll know it's working when:
- No errors in browser console
- Profile form submits successfully
- You see data in Firebase Console → Firestore → users collection
- Redirects to dashboard after completion
