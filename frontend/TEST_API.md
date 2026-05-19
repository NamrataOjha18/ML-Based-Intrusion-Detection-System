# API Connection Test

## Run this in your browser console (F12 → Console tab):

```javascript
// Test 1: Check API Base URL
console.log('API Base URL:', import.meta.env.VITE_API_URL || 'http://localhost:8000');

// Test 2: Test backend connection
fetch('http://localhost:8000/health')
  .then(r => r.json())
  .then(d => console.log('✓ Backend health:', d))
  .catch(e => console.error('✗ Backend error:', e));

// Test 3: Test capture start endpoint
fetch('http://localhost:8000/api/traffic/capture/start?session_name=ConsoleTest', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' }
})
  .then(r => r.json())
  .then(d => console.log('✓ Capture start response:', d))
  .catch(e => console.error('✗ Capture error:', e));

// Test 4: List all available interfaces
fetch('http://localhost:8000/api/traffic/interfaces')
  .then(r => r.json())
  .then(d => console.log('✓ Available interfaces:', d.interfaces.length))
  .catch(e => console.error('✗ Interfaces error:', e));
```

## Or test with axios (in browser console):

```javascript
// Using the app's axios instance
import axios from 'axios';

axios.get('http://localhost:8000/health')
  .then(r => console.log('✓ Health:', r.data))
  .catch(e => console.log('✗ Error:', e.response?.status, e.response?.data || e.message));

axios.post('http://localhost:8000/api/traffic/capture/start?session_name=AxiosTest')
  .then(r => console.log('✓ Capture:', r.data))
  .catch(e => console.log('✗ Error:', e.response?.status, e.response?.data || e.message));
```
