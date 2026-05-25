# Firebase Setup Instructions

## ✅ Backend is Already Configured!

Your `backend/.env` has been created with:
- ✅ Project ID: `campus-connect-otp`
- ✅ Service Account Email: `firebase-adminsdk-fbsvc@campus-connect-otp.iam.gserviceaccount.com`
- ✅ Private Key: (configured)

## ⚠️ Frontend Setup Required

You need to get the Firebase Web SDK configuration from Firebase Console:

### Steps:

1. Go to https://console.firebase.google.com/
2. Select your project: **campus-connect-otp**
3. Click the gear icon ⚙️ → **Project Settings**
4. Scroll down to **Your apps** section
5. Click the **Web** icon (`</>`)
6. Register a web app (app nickname: "ceg-connect")
7. You'll see your Firebase configuration - it looks like this:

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

### Create frontend/.env

Create a file named `.env` in the `frontend` folder with this content:

```env
VITE_FIREBASE_API_KEY=your-api-key-here
VITE_FIREBASE_AUTH_DOMAIN=campus-connect-otp.firebaseapp.com
VITE_FIREBASE_PROJECT_ID=campus-connect-otp
VITE_FIREBASE_STORAGE_BUCKET=campus-connect-otp.appspot.com
VITE_FIREBASE_MESSAGING_SENDER_ID=your-messaging-sender-id
VITE_FIREBASE_APP_ID=your-app-id
```

Replace the placeholder values with the actual values from Firebase Console.

### Enable Firebase Services

In Firebase Console, make sure these are enabled:

1. **Authentication** (Authentication → Sign-in method):
   - Enable "Email/Password" provider

2. **Firestore Database** (Firestore Database):
   - Click "Create database"
   - Start in production mode
   - Choose your location

3. **Storage** (Storage):
   - Click "Get started"
   - Start in production mode

### Enable Gmail App Password (for OTP)

1. Go to https://myaccount.google.com/
2. Click **Security**
3. Enable **2-Step Verification** (if not already enabled)
4. Search for "App passwords"
5. Select "Mail" and your device
6. Copy the 16-character password

Then edit `backend/.env` and add:
```
GMAIL_USER=your-email@gmail.com
GMAIL_APP_PASSWORD=xxxx xxxx xxxx xxxx
```

## Running the Application

Once both `.env` files are configured:

### Terminal 1 - Backend:
```powershell
cd "c:\Users\USER\Desktop\ceg connect\backend"
npm install
npm start
```

### Terminal 2 - Frontend:
```powershell
cd "c:\Users\USER\Desktop\ceg connect\frontend"
npm install
npm run dev
```

Then visit: http://localhost:5173
