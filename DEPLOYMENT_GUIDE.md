# CEG Connect - Deployment Guide

## 🚀 Hosting on Netlify (Frontend) + Backend

### Frontend Deployment (Netlify)

#### 1. Prepare for Production
```bash
# Build the frontend
cd frontend
npm run build
```

#### 2. Deploy to Netlify
1. Go to [netlify.com](https://netlify.com)
2. Sign up/Login
3. Click "Add new site" → "Deploy manually"
4. Drag and drop the `frontend/dist` folder
5. Your site will be live at `https://your-site-name.netlify.app`

#### 3. Environment Variables (Netlify)
1. Go to Site Settings → Environment Variables
2. Add your Firebase config:
```
VITE_FIREBASE_API_KEY=your-api-key
VITE_FIREBASE_AUTH_DOMAIN=your-domain
VITE_FIREBASE_PROJECT_ID=your-project-id
VITE_FIREBASE_STORAGE_BUCKET=your-bucket
VITE_FIREBASE_MESSAGING_SENDER_ID=your-sender-id
VITE_FIREBASE_APP_ID=your-app-id
```

### Backend Deployment Options

#### Option 1: Render (Recommended)
1. Go to [render.com](https://render.com)
2. Connect your GitHub repository
3. Create a new Web Service
4. Set build command: `cd backend && npm install`
5. Set start command: `cd backend && node index.js`
6. Add environment variables:
```
FIREBASE_PROJECT_ID=your-project-id
FIREBASE_CLIENT_EMAIL=your-client-email
FIREBASE_PRIVATE_KEY=your-private-key
GMAIL_USER=your-gmail
GMAIL_APP_PASSWORD=your-app-password
PORT=5000
NODE_ENV=production
FRONTEND_URL=https://your-netlify-site.netlify.app
```

#### Option 2: Railway
1. Go to [railway.app](https://railway.app)
2. Connect GitHub
3. Deploy backend folder
4. Add environment variables

#### Option 3: Vercel (Serverless)
1. Go to [vercel.com](https://vercel.com)
2. Import your repository
3. Set root directory to `backend`
4. Add environment variables

### Firebase Production Setup

#### 1. Enable Authentication
- Go to Firebase Console → Authentication
- Enable Email/Password authentication

#### 2. Create Firestore Database
- Go to Firebase Console → Firestore Database
- Create database in production mode
- Set security rules:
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

#### 3. Enable Storage
- Go to Firebase Console → Storage
- Get started
- Set rules:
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

### Update Frontend for Production

#### 1. Update API URLs
In `frontend/src/pages/Groups.tsx` and other files, change:
```javascript
// From
const response = await fetch(`http://localhost:5000/api/groups/${groupId}/join`, {

// To
const response = await fetch(`${import.meta.env.VITE_API_URL || 'https://your-backend-url.com'}/api/groups/${groupId}/join`, {
```

#### 2. Add Environment Variable
In Netlify, add:
```
VITE_API_URL=https://your-backend-url.com
```

### Multi-User Support

#### Firebase Quotas (Free Tier)
- **Authentication**: 10,000 users/month
- **Firestore**: 50,000 reads, 20,000 writes, 20,000 deletes/day
- **Storage**: 1 GB storage, 10 GB/month transfer

#### For More Users
- Upgrade to Firebase Blaze plan (pay-as-you-go)
- Or use Firebase Spark plan (free with higher limits)

### Testing Production

#### 1. Test Authentication
- Try signing up with different emails
- Test OTP functionality

#### 2. Test Groups
- Create groups
- Join/leave groups
- Send messages

#### 3. Test Profile
- Upload photos
- Edit profile information

### Monitoring

#### 1. Firebase Console
- Monitor user registrations
- Check Firestore usage
- View Storage usage

#### 2. Backend Logs
- Check Render/Railway/Vercel logs
- Monitor API errors

### Cost Estimation

#### Free Tier (Up to 100 users)
- Netlify: Free
- Render: Free (750 hours/month)
- Firebase: Free tier

#### Paid Tier (100+ users)
- Netlify: Free (or Pro $19/month)
- Render: $7/month
- Firebase: Pay-as-you-go

### Security Checklist

- ✅ Firebase Authentication enabled
- ✅ Firestore rules set
- ✅ Storage rules set
- ✅ CORS configured
- ✅ Environment variables secured
- ✅ API endpoints protected

### Troubleshooting

#### Common Issues
1. **CORS errors**: Check backend CORS configuration
2. **Authentication fails**: Verify Firebase config
3. **API not found**: Check backend URL in frontend
4. **Database errors**: Check Firestore rules

#### Debug Steps
1. Check browser console for errors
2. Check backend logs
3. Verify environment variables
4. Test API endpoints directly

---

## 🎉 Success!

Your CEG Connect app is now live and can be used by many users!

**Frontend**: `https://your-site.netlify.app`
**Backend**: `https://your-backend.render.com`
**Database**: Firebase Firestore
**Storage**: Firebase Storage
