# Quick Setup Guide for CEG Connect

## Why the page was empty

The empty page was caused by **two issues**:

1. ✅ **FIXED**: Tailwind CSS wasn't configured to scan your source files properly
2. ⚠️ **TODO**: Firebase environment variables need to be configured

## Step 1: Set up Firebase

1. Go to [Firebase Console](https://console.firebase.google.com/)
2. Create a new project or select an existing one
3. Go to **Project Settings** (gear icon)
4. Scroll down to **Your apps** section
5. Click **Web** icon (`</>`) to add a web app
6. Copy the Firebase configuration values

## Step 2: Configure Environment Variables

Edit the `frontend/.env` file and replace the placeholders:

```env
# Frontend Firebase Configuration (REQUIRED)
VITE_FIREBASE_API_KEY=your-actual-api-key
VITE_FIREBASE_AUTH_DOMAIN=your-project.firebaseapp.com
VITE_FIREBASE_PROJECT_ID=your-project-id
VITE_FIREBASE_STORAGE_BUCKET=your-project.appspot.com
VITE_FIREBASE_MESSAGING_SENDER_ID=your-sender-id
VITE_FIREBASE_APP_ID=your-app-id
```

**For Backend** - edit `backend/.env`:

```env
# Backend Firebase Admin SDK (REQUIRED)
FIREBASE_PROJECT_ID=your-project-id
FIREBASE_CLIENT_EMAIL=your-service-account-email
FIREBASE_PRIVATE_KEY="your-private-key"

# Gmail for OTP (REQUIRED)
GMAIL_USER=your-email@gmail.com
GMAIL_APP_PASSWORD=your-gmail-app-password
```

### Getting Firebase Admin SDK Credentials:

1. Go to Firebase Console → Project Settings → Service Accounts
2. Click "Generate new private key"
3. Download the JSON file
4. Copy `project_id`, `client_email`, and `private_key` to your `.env`

### Getting Gmail App Password:

1. Go to [Google Account Settings](https://myaccount.google.com/)
2. Security → 2-Step Verification (enable if not already)
3. Search for "App passwords"
4. Generate a password for "Mail"
5. Use this password in `GMAIL_APP_PASSWORD`

## Step 3: Enable Firebase Services

In Firebase Console, enable:

1. **Authentication**: Add "Email/Password" provider
2. **Firestore Database**: Create database in production mode
3. **Storage**: Default rules are fine for testing

## Step 4: Run the Application

### Backend (Terminal 1):
```powershell
cd backend
npm install
npm start
```

### Frontend (Terminal 2):
```powershell
cd frontend
npm install
npm run dev
```

## Step 5: Test the Application

1. Open http://localhost:5173
2. You should see the login page with CEG Connect branding
3. Enter any email ending with `@ceg.annauniv.edu`
4. Check your email for the OTP

## Troubleshooting

### Still seeing empty page?

1. Check browser console (F12) for errors
2. Make sure both backend and frontend are running
3. Verify `.env` files are in the correct directories
4. Restart the dev server after changing `.env`

### Firebase errors?

- Make sure Authentication is enabled
- Check Firestore rules allow read/write for authenticated users
- Verify API keys are correct in `.env`

### OTP not sending?

- Check Gmail app password is correct
- Verify backend is running on port 5000
- Check backend console for error messages
