# How to Configure Gmail for OTP

## Step 1: Go to Google Account Settings
1. Open your browser
2. Go to: **https://myaccount.google.com/**
3. Click **Security** tab (on the left side)

## Step 2: Enable 2-Step Verification
1. Scroll down to **"How you sign in to Google"** section
2. Click on **2-Step Verification**
3. Follow the steps to enable it (if not already enabled)
   - You'll need to verify with your phone

## Step 3: Generate App Password
1. After 2-Step Verification is enabled, go back to **Security** page
2. In the search bar at the top, type: **"App passwords"**
3. Click on **"App passwords"** from the results
4. You might need to sign in again
5. Under **"Select app"**, choose **"Mail"**
6. Under **"Select device"**, choose **"Other"** and type: **"CEG Connect Backend"**
7. Click **"Generate"**
8. You'll see a 16-character password like: `abcd efgh ijkl mnop`
9. **Copy this password** (you won't see it again!)

## Step 4: Add to backend/.env
1. Open the file: `backend\.env` (in VS Code or Notepad)
2. Find these lines:
   ```
   GMAIL_USER=your-email@gmail.com
   GMAIL_APP_PASSWORD=your-gmail-app-password
   ```
3. Replace with your actual Gmail:
   ```
   GMAIL_USER=rajabhuvaneswarig@gmail.com
   GMAIL_APP_PASSWORD=abcd efgh ijkl mnop
   ```
4. **Save the file**

## Step 5: Restart Backend
1. In your terminal, press **Ctrl+C** to stop the backend
2. Start it again:
   ```powershell
   cd backend
   npm start
   ```

## Test It!
1. Go to: http://localhost:5173
2. Enter your email: `rajabhuvaneswarig@gmail.com`
3. Click **"Send OTP"**
4. Check your Gmail inbox for the OTP code
5. Enter the code to log in!

## Troubleshooting

### "App passwords" option not showing?
- Make sure 2-Step Verification is enabled first
- Try refreshing the page
- Make sure you're using the correct Google account

### Still not working?
- Check that you copied the full 16-character password
- Make sure there are no extra spaces
- Verify the email address is correct in `.env` file
- Check the backend terminal for error messages

## Video Tutorial
If you need visual help, search YouTube for: **"how to create Gmail app password"**

---

**Need help?** Check the terminal where the backend is running for error messages.
