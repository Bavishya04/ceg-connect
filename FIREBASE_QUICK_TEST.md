# Quick Firebase Test

## Test Steps

### 1. Open Browser Console (F12)
Go to the profile setup page and run this in console:

```javascript
// Test Firebase connection
console.log('Auth user:', window.firebase?.auth?.currentUser);
console.log('Firebase app:', window.firebase?.app);
```

### 2. Check Firebase Console

#### A. Firestore Database
1. Go to Firebase Console → **Firestore Database**
2. If you see "Create database" → **Click it**
3. Select **"Start in production mode"**
4. Choose a region
5. Click **"Enable"**

#### B. Storage
1. Go to Firebase Console → **Storage**
2. If you see "Get Started" → **Click it**
3. Click **"Next"** → **"Done"**

### 3. Set Storage Rules
1. Go to Firebase Console → **Storage** → **Rules**
2. Replace with:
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
3. Click **"Publish"**

### 4. Test Profile Creation
1. Fill the profile form
2. **Don't upload a photo** (skip photo for now)
3. Click "Complete Profile"
4. Check console for detailed error messages

### 5. Check Results
- If successful: You'll be redirected to dashboard
- If failed: Check console for specific error message

## Common Issues

### Issue: "Firebase not initialized"
**Solution:** Check `.env` file has correct Firebase config

### Issue: "Permission denied"
**Solution:** Set Firestore rules:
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

### Issue: "Storage not found"
**Solution:** Enable Firebase Storage in console

## Success Test
After setup, you should see:
- No errors in console
- Profile data in Firebase Console → Firestore → users collection
- Redirect to dashboard
