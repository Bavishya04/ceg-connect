# 🔧 FIXED - How to Start CEG Connect Servers

## 🚨 **The Problem Was:**
- PowerShell doesn't support `&&` syntax
- Wrong directory paths
- Servers not starting properly

## ✅ **SOLUTION - Use This Script:**

### **Method 1: Use the PowerShell Script (Easiest)**
1. **Right-click** on `start-servers.ps1`
2. **Select "Run with PowerShell"**
3. **Wait for both servers to start**
4. **Go to**: http://localhost:5173

### **Method 2: Manual Commands (If script doesn't work)**

**Open TWO separate PowerShell windows:**

**Window 1 - Backend:**
```powershell
cd "C:\Users\kalai\Downloads\ceg connect - Copy\ceg connect - Copy\backend"
npm start
```

**Window 2 - Frontend:**
```powershell
cd "C:\Users\kalai\Downloads\ceg connect - Copy\ceg connect - Copy\frontend"
npm run dev
```

## 🧪 **Test the App:**

### **Step 1: Check Servers Are Running**
- **Backend**: Should show "Server running on port 5000"
- **Frontend**: Should show "Local: http://localhost:5173"

### **Step 2: Open the App**
1. **Go to**: http://localhost:5173 (NOT localhost:3000)
2. **Login** with your account
3. **Go to Communities**
4. **Click "View Posts →" on "bavi" community**

### **Step 3: Create a Post**
1. **Follow the community** if not already following
2. **Look for "What's on your mind?" button**
3. **Click it and create a post**

## 🔧 **If Still Blank Page:**

### **Add Post Directly to Firebase:**
1. **Go to**: https://console.firebase.google.com/
2. **Select project**: campus-connect-otp
3. **Go to Firestore Database**
4. **Navigate to**: communities → SUJpeTar8eIN6mmYeVef
5. **Click "+ Start collection"**
6. **Name it**: `posts`
7. **Add a document** with:
   - `text`: "Hello! This is my first post!"
   - `author`: "QRLBxSJGg1SbYNpUUJ3PoLlosd92"
   - `authorName`: "veerychetty123"
   - `timestamp`: (current date)
   - `likes`: []
   - `comments`: 0
8. **Update community**: Change `postCount` from `0` to `1`

## ✅ **Expected Results:**
- ✅ View Posts page loads (no blank white page)
- ✅ Shows "What's on your mind?" button
- ✅ Can create posts with text and images
- ✅ Posts appear in real-time

## 🚨 **Common Issues:**
- **Wrong URL**: Use localhost:5173 (NOT localhost:3000)
- **Servers not running**: Check both PowerShell windows
- **Blank page**: Add post directly in Firebase Console

## 📞 **Next Steps:**
1. **Run the script** or use manual commands
2. **Wait for both servers to start**
3. **Go to http://localhost:5173**
4. **Test creating a post**
5. **Let me know what happens!**
