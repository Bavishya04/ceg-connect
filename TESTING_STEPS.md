# Testing Steps - CEG Connect

## ✅ Backend Status
- Running on: http://localhost:5000
- Firebase: Configured
- Email service: Configured

## ✅ Frontend Status
- Running on: http://localhost:3001

## 🧪 Testing Steps

### 1. Open the Application
Go to: http://localhost:3001

### 2. Login with Email + OTP

1. Enter your email address (e.g., `bavishyanarayanan123@gmail.com`)
2. Click **"Send OTP"**
3. Check your Gmail inbox for the OTP code
4. Enter the 6-digit code
5. Click **"Verify"**

### 3. Complete Profile Setup

1. Fill in your profile details:
   - Full Name
   - Registration Number
   - Department
   - Year of Study
   - (Optional) Upload profile photo
2. Click **"Complete Profile"**

### 4. Explore Dashboard

After profile setup, you'll see the Dashboard with:
- Quick actions
- Recent activity
- Stats

---

## 🔧 If You See "User not authenticated":

This means you haven't logged in yet. Follow these steps:

1. Go to: http://localhost:3001/login
2. Enter your email
3. Click "Send OTP"
4. Check Gmail
5. Enter OTP code
6. You'll be automatically redirected to profile setup

---

## 🐛 Troubleshooting

### Problem: "Network error" when sending OTP
- Check if backend is running: `http://localhost:5000`
- Check backend console for errors

### Problem: "Firebase not initialized"
- Check if Firebase services are enabled:
  - Authentication (Email/Password enabled)
  - Firestore Database (created)

### Problem: OTP not received
- Check spam folder
- Check Gmail app password is correct in `backend/.env`
- Check backend console for email errors

### Problem: Blank page
- Open browser console (F12)
- Check for errors
- Hard refresh (Ctrl+F5)

---

## 📝 Next Steps After Setup

1. Enable Authentication in Firebase
2. Create Firestore Database
3. Test the login flow
4. Complete your profile
5. Explore features!

---

## 🎉 Success Indicators

✅ You'll know it's working when:
- You can send OTP successfully
- OTP arrives in your Gmail
- You can verify and log in
- Profile setup page loads without "User not authenticated"
- Dashboard appears after profile completion
