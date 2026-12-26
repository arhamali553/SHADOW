# SHADOW – Troubleshooting Guide

**Project:** SHADOW – Security Assessment Platform  
**Location:** `D:\SHADOW`

## Common Issues & Solutions

### Backend Issues

#### 1. Backend won't start

**Symptom:** `python main.py` fails or exits immediately.

**Possible Causes & Solutions:**

| Issue | Solution |
|-------|----------|
| Python not found | Install Python 3.11+ and add to PATH |
| Virtual environment not activated | Run `.venv\Scripts\Activate.ps1` |
| Missing dependencies | Run `pip install -r backend/requirements.txt` |
| Port 8000 in use | Another process is using port 8000. Stop it or change `SHADOW_PORT` in `.env` |
| Execution policy error | Run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` |

**Example: Changing port**
```powershell
# Edit .env
SHADOW_PORT=8001
```

---

#### 2. MongoDB Connection Failed

**Symptom:** `/health/database` returns `connected: false` or backend logs show connection errors.

**Possible Causes & Solutions:**

| Issue | Solution |
|-------|----------|
| MONGODB_URI not set | Copy `.env.example` to `.env` and set `MONGODB_URI` |
| Invalid URI format | Ensure URI starts with `mongodb+srv://` |
| Network blocked | Check firewall and network access to MongoDB Atlas |
| Wrong credentials | Verify username and password in URI |
| IP not whitelisted | Add your IP to MongoDB Atlas network access |

**Test connection:**
```powershell
curl http://127.0.0.1:8000/health/database
```

Expected response:
```json
{
  "status": "healthy",
  "service": "shadow-backend",
  "database": "mongodb",
  "connected": true
}
```

---

#### 3. Authentication Issues

**Symptom:** Login/register fails or token invalid.

| Issue | Solution |
|-------|----------|
| JWT_SECRET_KEY not set | Set `JWT_SECRET_KEY` in `.env` |
| Token expired | Tokens expire after `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` (default 30 min). Log in again |
| Wrong email/password | Verify credentials |
| Account inactive | Contact admin to activate account |

---

### Frontend Issues

#### 4. Frontend won't start

**Symptom:** `npm run dev` fails.

| Issue | Solution |
|-------|----------|
| Node.js not installed | Install Node.js LTS |
| Dependencies not installed | Run `npm install` in `frontend/` |
| Port 5173 in use | Another process is using port 5173 |
| Vite config error | Check `vite.config.js` |

---

#### 5. Frontend can't connect to backend

**Symptom:** API calls fail with CORS or network errors.

| Issue | Solution |
|-------|----------|
| Backend not running | Start `python main.py` |
| Wrong API URL | Set `VITE_API_BASE_URL=http://127.0.0.1:8000` in frontend `.env` |
| CORS error | Backend CORS allows localhost:5173, localhost:8000, 127.0.0.1:5173, 127.0.0.1:8000 |
| Backend not running | Start backend first |

---

### Specific Feature Issues

#### 6. ZAP Integration

**Symptom:** ZAP connection fails or scan doesn't work.

| Issue | Solution |
|-------|----------|
| ZAP not running | Start OWASP ZAP with API enabled |
| Wrong ZAP API URL | Set `ZAP_API_URL` in `.env` (default: `http://127.0.0.1:8080`) |
| Wrong API key | Set `ZAP_API_KEY` in `.env` |
| ZAP API disabled | Enable API in ZAP options |

**Test ZAP connection:**
```powershell
# After logging in, visit:
http://127.0.0.1:8000/zap/connection
```

#### 7. AI Assistant

**Symptom:** AI assistant doesn't respond or returns errors.

| Issue | Solution |
|-------|----------|
| AI_API_KEY not set | Set `AI_API_KEY` in `.env` |
| Wrong AI_API_URL | Set `AI_API_URL` in `.env` |
| AI provider down | Check provider status |
| Rate limit exceeded | Wait and retry |

**Test AI connection:**
```powershell
# After logging in, visit:
http://127.0.0.1:8000/ai/connection
```

#### 8. Report Generation

**Symptom:** Report generation fails or download doesn't work.

| Issue | Solution |
|-------|----------|
| Report directory not writable | Check permissions on `./reports/` |
| Large report takes time | Wait for generation to complete |
| Download fails | Check if report file exists |

---

### Database Issues

#### 9. MongoDB Connection Issues

**Symptom:** Database endpoints return `connected: false`.

| Issue | Solution |
|-------|----------|
| MONGODB_URI not set | Set in `.env` |
| Invalid URI format | Use `mongodb+srv://` format |
| Network blocked | Check firewall |
| IP not whitelisted | Add your IP to MongoDB Atlas |
| Wrong credentials | Verify username/password |

**Test MongoDB connection:**
```powershell
curl http://127.0.0.1:8000/health/database
```

---

### Performance Issues

#### 10. Slow Performance

**Symptom:** Application is slow.

| Issue | Solution |
|-------|----------|
| Large number of assessments | Delete old assessments |
| Large number of vulnerabilities | Delete old findings |
| Slow MongoDB | Check Atlas connection |
| Low memory | Close other applications |
| High CPU usage | Close other applications |

---

### Common Error Messages

| Error Message | Meaning | Solution |
|---------------|---------|----------|
| `{"error":"Not authenticated"}` | No JWT token or invalid token | Log in again |
| `{"error":"Insufficient permissions"}` | User doesn't have required role | Contact admin |
| `{"error":"Rate limit exceeded"}` | Too many requests | Wait and retry |
| `{"error":"Database unavailable"}` | MongoDB not connected | Check MONGODB_URI |
| `{"error":"Target not found"}` | Target doesn't exist | Register target first |
| `{"error":"Host not in authorized targets list"}` | Target not in ASSESSMENT_ALLOWED_HOSTS | Add host to allowed hosts |

---

### Getting Help

If you encounter an issue not covered here:

1. Check the browser console (F12 → Console) for frontend errors
2. Check the backend terminal output for server errors
3. Check the Network tab (F12 → Network) for failed API requests
4. Check the `.env` file for correct configuration
5. Check the README.md for setup instructions
6. Check the ISSUES section of the project repository

## Log Locations

| Log Type | Location |
|----------|----------|
| Backend server logs | Terminal output from `python main.py` |
| Frontend logs | Terminal output from `npm run dev` |
| Browser console | F12 → Console tab |
| Network requests | F12 → Network tab |

## Contact

For issues not covered here, please check the project documentation or create an issue in the project repository.
