# 🔧 How to Change Frontend Port - CEG Connect

## ✅ **DONE! I've Changed Your Port to 5173**

I've updated your `vite.config.ts` file to use port 5173 (the standard Vite port).

## 🚀 **Next Steps:**

### **Step 1: Restart Your Frontend Server**
```powershell
# Stop the current server (Ctrl+C in the terminal)
# Then restart:
cd "C:\Users\kalai\Downloads\ceg connect - Copy\ceg connect - Copy\frontend"
npm run dev
```

### **Step 2: Test Your App**
1. **Go to**: http://localhost:5173 (NOT localhost:3000)
2. **Login** with your account
3. **Go to Communities**
4. **Click "View Posts →" on "bavi" community**

## 🎯 **Why Port 5173?**

- ✅ **Standard Vite port** (default for Vite projects)
- ✅ **Avoids conflicts** with other services
- ✅ **Better for development** and deployment

## 🛠️ **If You Want a Different Port:**

### **Option 1: Change in vite.config.ts**
```typescript
server: {
  port: 4000,  // Change to any port you want
  host: true
}
```

### **Option 2: Command Line Override**
```powershell
npm run dev -- --port 4000
```

### **Option 3: Environment Variable**
Create `frontend/.env`:
```env
VITE_PORT=4000
```

## 📱 **Your App URLs:**

- **Frontend**: http://localhost:5173
- **Backend**: http://localhost:5000

## 🧪 **Test Your App:**

1. **Make sure both servers are running:**
   - Backend: Should show "Server running on port 5000"
   - Frontend: Should show "Local: http://localhost:5173"

2. **Open your app**: http://localhost:5173
3. **Login** with your account
4. **Go to Communities**
5. **Click "View Posts →" on "bavi" community**
6. **You should see the community page with posting functionality!**

## 🚨 **If Still Not Working:**

### **Check These:**
1. **Are both servers running?**
2. **Are you using the correct URL?** (localhost:5173)
3. **Check browser console (F12)** for errors
4. **Make sure you're following the community** before posting

## 📞 **Next Steps:**

1. **Restart your frontend server**
2. **Test at http://localhost:5173**
3. **Let me know what happens!**

The port change should fix the URL issue and make your app work properly!
