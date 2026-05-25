# 🔍 Debug Blank Page Issue

## 🚨 **Still Getting Blank Page? Let's Debug This Step by Step:**

### **Step 1: Check Browser Console (F12)**
1. **Press F12** in your browser
2. **Click "Console" tab**
3. **Look for errors** like:
   - "Firebase not initialized"
   - "Permission denied"
   - "Network error"
   - "Failed to fetch"
4. **Take a screenshot** of any errors

### **Step 2: Check Network Tab**
1. **Press F12** in your browser
2. **Click "Network" tab**
3. **Refresh the page**
4. **Look for failed requests** (red entries)
5. **Check if Firebase requests are failing**

### **Step 3: Check if Servers Are Running**
```powershell
# Check if backend is running
curl http://localhost:5000/api/health

# Check if frontend is running
curl http://localhost:5173
```

### **Step 4: Check Firebase Configuration**
1. **Open browser console (F12)**
2. **Type**: `console.log('Firebase:', window.firebase)`
3. **Press Enter**
4. **Check if Firebase is loaded**

### **Step 5: Check Environment Variables**
1. **Check if `frontend/.env` exists**
2. **Check if it has real Firebase credentials**
3. **Restart frontend server after adding .env**

## 🛠️ **Common Fixes:**

### **Fix 1: Add Firebase Environment File**
Create `frontend/.env`:
```env
VITE_FIREBASE_API_KEY=your-actual-api-key
VITE_FIREBASE_AUTH_DOMAIN=campus-connect-otp.firebaseapp.com
VITE_FIREBASE_PROJECT_ID=campus-connect-otp
VITE_FIREBASE_STORAGE_BUCKET=campus-connect-otp.appspot.com
VITE_FIREBASE_MESSAGING_SENDER_ID=your-messaging-sender-id
VITE_FIREBASE_APP_ID=your-app-id
```

### **Fix 2: Restart Both Servers**
```powershell
# Stop both servers (Ctrl+C)
# Then restart:

# Backend
cd "C:\Users\kalai\Downloads\ceg connect - Copy\ceg connect - Copy\backend"
npm start

# Frontend
cd "C:\Users\kalai\Downloads\ceg connect - Copy\ceg connect - Copy\frontend"
npm run dev
```

### **Fix 3: Check Firebase Rules**
1. **Go to Firebase Console**
2. **Go to Firestore Database**
3. **Click "Rules" tab**
4. **Make sure rules allow read/write access**

### **Fix 4: Check Authentication**
1. **Make sure you're logged in** to your app
2. **Check if user profile is loaded**
3. **Check if you're following the community**

## 🧪 **Quick Test:**

### **Test 1: Check if Firebase is Working**
1. **Open browser console (F12)**
2. **Type**: `console.log('DB:', window.firebase)`
3. **Press Enter**
4. **Check if Firebase is loaded**

### **Test 2: Check if Community Data is Loading**
1. **Open browser console (F12)**
2. **Look for console logs** like:
   - "Fetching community: SUJpeTar8elN6mmYeVef"
   - "Community data: {...}"
   - "Posts snapshot: X posts"

### **Test 3: Check Network Requests**
1. **Open browser console (F12)**
2. **Click "Network" tab**
3. **Refresh the page**
4. **Look for Firebase requests**

## 📞 **Next Steps:**

1. **Check browser console (F12)** for errors
2. **Take a screenshot** of any errors
3. **Check if servers are running**
4. **Check if Firebase is loaded**
5. **Let me know what you find!**

The blank page means there's a JavaScript error or Firebase connection issue. Let's debug this step by step!
