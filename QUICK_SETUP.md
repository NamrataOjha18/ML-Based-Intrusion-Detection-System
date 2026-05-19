# 🚀 Quick Setup Guide - Advanced Traffic Capture

## Installation & Setup

### Step 1: Database Migration
The new system requires database tables for sessions and captured packets.

```powershell
# Navigate to backend directory
cd "c:\Users\subra\Downloads\ML Based Intrustion Detection System\backend"

# Restart the backend to create new tables
# If using Docker:
docker-compose down
docker-compose up --build -d

# If running locally:
# Stop your current FastAPI server (Ctrl+C)
# Then restart it:
uvicorn app.main:main --reload
```

The system will automatically create the following tables:
- `capture_sessions` - Stores session metadata
- `captured_packets` - Stores individual packets

### Step 2: Verify Installation

1. Start the backend (should be running on http://localhost:8000)
2. Start the frontend (should be running on http://localhost:5173)
3. Navigate to the Live Traffic Monitor page

### Step 3: Test the System

#### Create Your First Session
1. Click **"New Session"** button
2. Enter name: "Test Session 1"
3. Click **"Create & Start"**
4. You should see packets being captured immediately

#### Test Persistence
1. While capture is active, navigate to another page (e.g., Dashboard)
2. Return to Live Traffic Monitor
3. Your session should auto-resume with all captured packets!

#### Test Export
1. Let some packets accumulate (at least 100)
2. Click the **download icon** (next to folder icon)
3. A CSV file should download with your capture data

## What's New? 🎉

### Before (Old System)
❌ Lost all captured traffic when switching pages  
❌ No way to save or export captures  
❌ Had to manually restart capture after navigation  
❌ No session management or history  
❌ Data only in memory (volatile)  

### After (New System)
✅ **Persistent storage** - All packets saved to database  
✅ **Auto-resume** - Capture continues across page navigation  
✅ **Session management** - Create, load, and manage multiple sessions  
✅ **Export functionality** - Download as CSV or JSON  
✅ **Session history** - Browse and reload past captures  
✅ **Enhanced UI** - Better controls and status indicators  

## Key Features

### 1. Session Persistence
```
You capture traffic → Switch to Alerts page → Come back
Result: All your traffic is still there! ✨
```

### 2. Session Management
- Create multiple named sessions
- Load previous sessions anytime
- Delete old sessions to free space
- View session statistics

### 3. Export Capabilities
- **CSV**: Perfect for Excel/Google Sheets analysis
- **JSON**: For programmatic processing

### 4. Auto-Resume
- Browser remembers your active session
- Automatically loads when you return
- No manual intervention needed

## File Changes Summary

### Backend Changes
```
✅ NEW: backend/app/models/capture_session.py
   - CaptureSession model
   - CapturedPacket model

✅ UPDATED: backend/app/models/__init__.py
   - Imports new models

✅ UPDATED: backend/app/routes/traffic.py
   - Complete rewrite with persistence
   - Session management endpoints
   - Export functionality
   - Batch database commits

✅ BACKUP: backend/app/routes/traffic_backup.py
   - Original version saved as backup
```

### Frontend Changes
```
✅ UPDATED: frontend/src/services/api.js
   - New session management API calls
   - Export endpoints
   - Updated capture endpoints

✅ UPDATED: frontend/src/pages/LiveTrafficMonitor.jsx
   - Session creation dialog
   - Session browser dialog
   - Auto-resume functionality
   - Export buttons
   - Notification system
   - localStorage persistence

✅ BACKUP: frontend/src/pages/LiveTrafficMonitor_backup.jsx
   - Original version saved as backup
```

### Documentation
```
✅ NEW: ADVANCED_CAPTURE_GUIDE.md
   - Complete feature documentation
   - API reference
   - Usage examples
   - Troubleshooting guide

✅ NEW: QUICK_SETUP.md
   - This file
```

## Database Schema

### capture_sessions
| Column | Type | Description |
|--------|------|-------------|
| id | String (UUID) | Primary key |
| name | String | Session name |
| description | Text | Optional description |
| interface | String | Interface GUID |
| interface_name | String | Friendly name |
| started_at | DateTime | Start time |
| stopped_at | DateTime | End time (nullable) |
| is_active | Boolean | Active status |
| ml_enabled | Boolean | ML detection on/off |
| total_packets | Integer | Packet count |
| total_bytes | Integer | Byte count |
| threat_count | Integer | Threat count |
| statistics | JSON | Session stats |

### captured_packets
| Column | Type | Description |
|--------|------|-------------|
| id | Integer | Auto-increment PK |
| session_id | String | FK to sessions |
| timestamp | DateTime | Capture time |
| source_ip | String | Source IP |
| source_port | Integer | Source port |
| dest_ip | String | Destination IP |
| dest_port | Integer | Destination port |
| protocol | String | Protocol type |
| packet_size | Integer | Size in bytes |
| threat_level | String | normal/low/medium/high/critical |
| attack_type | String | Attack type if detected |
| confidence | Integer | 0-100 percentage |
| tcp_flags | String | TCP flags |
| interface | String | Capture interface |
| raw_data | JSON | Additional metadata |

## API Quick Reference

### Session Management
```http
# Create session
POST /api/traffic/sessions
Body: { "name": "My Session", "description": "...", "interface": "...", "ml_enabled": true }

# List sessions
GET /api/traffic/sessions?skip=0&limit=50

# Get session details
GET /api/traffic/sessions/{session_id}

# Delete session
DELETE /api/traffic/sessions/{session_id}

# Get session packets
GET /api/traffic/sessions/{session_id}/packets?limit=1000&threat_level=high
```

### Capture Control
```http
# Start capture (new session)
POST /api/traffic/capture/start?session_name=My%20Session

# Resume capture (existing session)
POST /api/traffic/capture/start?session_id={session_id}

# Stop capture
POST /api/traffic/capture/stop

# Get status
GET /api/traffic/capture/status
```

### Export
```http
# Export as CSV
GET /api/traffic/sessions/{session_id}/export/csv

# Export as JSON
GET /api/traffic/sessions/{session_id}/export/json
```

### Live Stream
```http
# Get live packets (current session)
GET /api/traffic/live/stream?limit=100

# Get session packets
GET /api/traffic/live/stream?limit=100&session_id={session_id}
```

## Troubleshooting

### Issue: Backend won't start
**Solution**: Check if the database migration failed
```powershell
# Check logs
docker-compose logs backend

# Or if running locally
# Check terminal output for errors
```

### Issue: Tables not created
**Solution**: Force table creation
```python
# In Python console or script
from app.database import engine, Base
Base.metadata.create_all(bind=engine)
```

### Issue: Auto-resume not working
**Solution**: Check browser localStorage
1. Open DevTools (F12)
2. Go to Application → Local Storage
3. Look for `currentSessionId` key
4. Should contain a UUID string

### Issue: Export downloads empty file
**Solution**: 
- Ensure session has captured packets
- Check backend logs for export errors
- Verify session ID is correct

## Performance Tips

### For Large Captures (>10,000 packets)
1. **Use Filters**: Filter by threat level to reduce dataset
2. **Export Regularly**: Don't let sessions grow too large
3. **Database Maintenance**: Periodically delete old sessions
4. **Batch Queries**: Use pagination when loading packets

### For Long-term Monitoring
1. **Create Daily Sessions**: New session each day for organization
2. **Auto-stop**: Stop capture during off-hours
3. **Export & Archive**: Export important sessions for backup
4. **Storage Planning**: Monitor database growth

## Next Steps

1. ✅ Restart your backend to apply changes
2. ✅ Test creating a session
3. ✅ Test page navigation (persistence)
4. ✅ Test export functionality
5. ✅ Read ADVANCED_CAPTURE_GUIDE.md for detailed info

## Support

If you encounter issues:
1. Check backend logs for errors
2. Verify database connectivity
3. Ensure tables were created
4. Check browser console (F12) for frontend errors
5. Refer to troubleshooting sections in documentation

---

**Ready to test!** 🎉

Start your backend, open the Traffic Monitor, and create your first persistent capture session!
