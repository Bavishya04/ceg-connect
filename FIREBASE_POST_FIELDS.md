# 📝 Firebase Post Fields - Step by Step

## 🎯 **You're in the right place!** 
You're creating a `posts` subcollection under the "bavi" community. Now add these fields:

## 🛠️ **Step-by-Step Field Entry:**

### **Field 1: Text Content**
- **Field**: `text`
- **Type**: `string`
- **Value**: `Hello! This is my first post in the bavi community!`
- **Click "Add field"**

### **Field 2: Author ID**
- **Field**: `author`
- **Type**: `string`
- **Value**: `QRLBxSJGg1SbYNpUUJ3PoLlosd92`
- **Click "Add field"**

### **Field 3: Author Name**
- **Field**: `authorName`
- **Type**: `string`
- **Value**: `veerychetty123`
- **Click "Add field"**

### **Field 4: Author Photo**
- **Field**: `authorPhoto`
- **Type**: `string`
- **Value**: (leave empty)
- **Click "Add field"**

### **Field 5: Timestamp**
- **Field**: `timestamp`
- **Type**: `timestamp`
- **Value**: (click the timestamp icon to set current date/time)
- **Click "Add field"**

### **Field 6: Likes Array**
- **Field**: `likes`
- **Type**: `array`
- **Value**: (leave empty - it will create an empty array)
- **Click "Add field"**

### **Field 7: Comments Count**
- **Field**: `comments`
- **Type**: `number`
- **Value**: `0`
- **Click "Add field"**

## ✅ **After Adding All Fields:**
1. **Click "Save"**
2. **Go back to the community document**
3. **Update `postCount` from `0` to `1`**
4. **Test your app at http://localhost:5173**

## 🎯 **Expected Result:**
Your post should now appear in the frontend when you click "View Posts →" on the "bavi" community!
