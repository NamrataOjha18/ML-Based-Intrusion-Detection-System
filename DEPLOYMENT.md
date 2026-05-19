# IDS/IPS System - Deployment Guide

This guide covers deploying your ML-Based Intrusion Detection System to production environments.

## Table of Contents
1. [Quick Deploy (Docker)](#quick-deploy-docker)
2. [Cloud Deployment](#cloud-deployment)
3. [Traditional Server Deployment](#traditional-server-deployment)
4. [Production Checklist](#production-checklist)

---

## Quick Deploy (Docker)

### Prerequisites
- Docker installed
- Docker Compose installed

### Steps

1. **Build and run with Docker Compose:**
```bash
docker-compose up -d
```

2. **Access the application:**
- Frontend: http://your-server-ip:5173
- Backend API: http://your-server-ip:8000

That's it! The system is now running with PostgreSQL database.

---

## Cloud Deployment

### Option 1: AWS Deployment

#### Using AWS EC2 + RDS

**1. Create RDS PostgreSQL Database:**
```bash
# In AWS Console:
- Navigate to RDS
- Create Database (PostgreSQL 14+)
- Note: endpoint, username, password
```

**2. Launch EC2 Instance:**
```bash
# Choose Ubuntu 22.04 LTS
# Instance type: t3.medium or larger
# Open ports: 80, 443, 8000, 5173 (or configure nginx)
```

**3. SSH into EC2 and setup:**
```bash
ssh -i your-key.pem ubuntu@your-ec2-ip

# Install dependencies
sudo apt update
sudo apt install -y python3.12 python3-pip nodejs npm nginx

# Clone your repository
git clone <your-repo-url>
cd "ML Based Intrustion Detection System"

# Backend setup
cd backend
pip3 install -r requirements.txt

# Create .env file
cat > .env << EOF
DATABASE_URL=postgresql://username:password@your-rds-endpoint:5432/idsdb
SECRET_KEY=$(openssl rand -hex 32)
ENVIRONMENT=production
DEBUG=false
EOF

# Frontend setup
cd ../frontend
npm install
npm run build

# Configure nginx
sudo nano /etc/nginx/sites-available/ids-ips
```

**Nginx configuration:**
```nginx
server {
    listen 80;
    server_name your-domain.com;

    # Frontend
    location / {
        root /home/ubuntu/ML Based Intrustion Detection System/frontend/dist;
        try_files $uri $uri/ /index.html;
    }

    # Backend API
    location /api {
        proxy_pass http://localhost:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

**4. Setup systemd services:**

Backend service (`/etc/systemd/system/ids-backend.service`):
```ini
[Unit]
Description=IDS/IPS Backend API
After=network.target

[Service]
Type=simple
User=ubuntu
WorkingDirectory=/home/ubuntu/ML Based Intrustion Detection System/backend
Environment="PATH=/home/ubuntu/.local/bin:/usr/bin"
ExecStart=/usr/bin/python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000
Restart=always

[Install]
WantedBy=multi-user.target
```

**5. Start services:**
```bash
sudo systemctl enable ids-backend
sudo systemctl start ids-backend
sudo systemctl enable nginx
sudo systemctl restart nginx
```

#### Using AWS Elastic Beanstalk

**1. Install EB CLI:**
```bash
pip install awsebcli
```

**2. Initialize:**
```bash
cd backend
eb init -p python-3.12 ids-ips-backend
eb create production-env
```

**3. Deploy:**
```bash
eb deploy
```

---

### Option 2: Google Cloud Platform (GCP)

**1. Create Cloud SQL (PostgreSQL):**
```bash
gcloud sql instances create ids-db \
    --database-version=POSTGRES_14 \
    --tier=db-f1-micro \
    --region=us-central1
```

**2. Deploy to Cloud Run:**

Backend:
```bash
cd backend
gcloud run deploy ids-backend \
    --source . \
    --platform managed \
    --region us-central1 \
    --allow-unauthenticated
```

Frontend:
```bash
cd frontend
npm run build
gcloud storage buckets create gs://your-bucket-name
gcloud storage cp -r dist/* gs://your-bucket-name
gcloud storage buckets update gs://your-bucket-name --web-main-page-suffix=index.html
```

---

### Option 3: Azure Deployment

**1. Create Azure Database for PostgreSQL:**
```bash
az postgres server create \
    --resource-group ids-rg \
    --name ids-db-server \
    --location eastus \
    --admin-user dbadmin \
    --admin-password <password> \
    --sku-name B_Gen5_1
```

**2. Deploy Backend to App Service:**
```bash
cd backend
az webapp up \
    --runtime PYTHON:3.12 \
    --sku B1 \
    --name ids-backend-app
```

**3. Deploy Frontend to Azure Static Web Apps:**
```bash
cd frontend
npm run build
az staticwebapp create \
    --name ids-frontend \
    --resource-group ids-rg \
    --source dist
```

---

### Option 4: DigitalOcean

**1. Create Droplet:**
- Ubuntu 22.04
- 2GB RAM minimum
- Enable monitoring

**2. Setup (same as AWS EC2 steps above)**

**3. Use DigitalOcean Managed PostgreSQL:**
- Create database cluster
- Add connection string to `.env`

---

### Option 5: Heroku (Simple)

**Backend:**
```bash
cd backend
heroku create ids-backend
heroku addons:create heroku-postgresql:mini
git push heroku main
```

**Frontend:**
```bash
cd frontend
# Update API_URL in .env to point to Heroku backend
npm run build

# Deploy to Netlify, Vercel, or GitHub Pages
npx netlify-cli deploy --prod --dir=dist
```

---

## Traditional Server Deployment

### VPS/Bare Metal Server Setup

**1. Install dependencies:**
```bash
# Ubuntu/Debian
sudo apt update
sudo apt install -y python3.12 python3-pip python3-venv \
    postgresql postgresql-contrib nginx nodejs npm \
    supervisor git

# Start PostgreSQL
sudo systemctl start postgresql
sudo systemctl enable postgresql
```

**2. Create database:**
```bash
sudo -u postgres psql
CREATE DATABASE idsdb;
CREATE USER idsuser WITH PASSWORD 'secure_password';
GRANT ALL PRIVILEGES ON DATABASE idsdb TO idsuser;
\q
```

**3. Setup application:**
```bash
cd /opt
sudo git clone <your-repo> ids-ips
cd ids-ips

# Backend
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Create .env
cat > .env << EOF
DATABASE_URL=postgresql://idsuser:secure_password@localhost/idsdb
SECRET_KEY=$(openssl rand -hex 32)
ENVIRONMENT=production
DEBUG=false
EOF

# Frontend
cd ../frontend
npm install
npm run build
```

**4. Configure Supervisor (process manager):**

`/etc/supervisor/conf.d/ids-backend.conf`:
```ini
[program:ids-backend]
command=/opt/ids-ips/backend/venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
directory=/opt/ids-ips/backend
user=www-data
autostart=true
autorestart=true
stderr_logfile=/var/log/ids-backend.err.log
stdout_logfile=/var/log/ids-backend.out.log
```

**5. Configure Nginx:**

`/etc/nginx/sites-available/ids-ips`:
```nginx
server {
    listen 80;
    server_name your-domain.com;

    # Frontend
    location / {
        root /opt/ids-ips/frontend/dist;
        try_files $uri $uri/ /index.html;
        add_header Cache-Control "public, max-age=3600";
    }

    # Backend API
    location /api {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_cache_bypass $http_upgrade;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    # WebSocket support
    location /ws {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
```

**6. Enable and start:**
```bash
sudo ln -s /etc/nginx/sites-available/ids-ips /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl restart nginx

sudo supervisorctl reread
sudo supervisorctl update
sudo supervisorctl start ids-backend
```

**7. Setup SSL with Let's Encrypt:**
```bash
sudo apt install certbot python3-certbot-nginx
sudo certbot --nginx -d your-domain.com
```

---

## Production Checklist

### Security

- [ ] **Environment Variables:**
  - [ ] Change `SECRET_KEY` to a strong random value
  - [ ] Set `DEBUG=false`
  - [ ] Use strong database passwords
  - [ ] Never commit `.env` files

- [ ] **Database Security:**
  - [ ] Enable SSL for database connections
  - [ ] Use connection pooling
  - [ ] Regular backups configured
  - [ ] Restrict database access to app servers only

- [ ] **API Security:**
  - [ ] Enable CORS with specific origins
  - [ ] Implement rate limiting
  - [ ] Use HTTPS only
  - [ ] Add API authentication/authorization

- [ ] **Server Hardening:**
  - [ ] Firewall configured (ufw/iptables)
  - [ ] SSH key authentication only
  - [ ] Disable root login
  - [ ] Keep system updated

### Performance

- [ ] **Frontend:**
  - [ ] Build optimized production bundle
  - [ ] Enable gzip/brotli compression
  - [ ] Configure CDN for static assets
  - [ ] Implement caching headers

- [ ] **Backend:**
  - [ ] Use production ASGI server (uvicorn with workers)
  - [ ] Configure database connection pooling
  - [ ] Implement caching (Redis)
  - [ ] Enable API response compression

### Monitoring

- [ ] **Application Monitoring:**
  - [ ] Setup logging (centralized)
  - [ ] Error tracking (Sentry)
  - [ ] Performance monitoring (New Relic/DataDog)
  - [ ] Uptime monitoring (UptimeRobot)

- [ ] **Infrastructure:**
  - [ ] Server metrics (CPU, RAM, Disk)
  - [ ] Database monitoring
  - [ ] Network monitoring
  - [ ] Alert configuration

### Scaling Configuration

**Horizontal Scaling (Multiple Servers):**

```bash
# Run multiple uvicorn workers
uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4

# Or use Gunicorn
gunicorn app.main:app -w 4 -k uvicorn.workers.UvicornWorker --bind 0.0.0.0:8000
```

**Load Balancer (Nginx):**
```nginx
upstream backend {
    server 127.0.0.1:8001;
    server 127.0.0.1:8002;
    server 127.0.0.1:8003;
    server 127.0.0.1:8004;
}

server {
    location /api {
        proxy_pass http://backend;
    }
}
```

---

## Environment Variables Reference

### Backend `.env`

```bash
# Database
DATABASE_URL=postgresql://user:pass@host:5432/dbname

# Security
SECRET_KEY=your-secret-key-here
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=30

# Environment
ENVIRONMENT=production
DEBUG=false

# CORS (optional)
CORS_ORIGINS=https://yourdomain.com,https://www.yourdomain.com

# Optional: Redis for caching
REDIS_URL=redis://localhost:6379/0

# Optional: Email notifications
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASSWORD=your-app-password
```

### Frontend `.env.production`

```bash
VITE_API_URL=https://api.yourdomain.com
VITE_WS_URL=wss://api.yourdomain.com/ws
```

---

## Backup Strategy

### Database Backups

**Automated PostgreSQL backup:**
```bash
#!/bin/bash
# /opt/scripts/backup-db.sh

BACKUP_DIR="/backups/postgresql"
DATE=$(date +%Y%m%d_%H%M%S)
DB_NAME="idsdb"

mkdir -p $BACKUP_DIR
pg_dump -U idsuser $DB_NAME | gzip > $BACKUP_DIR/backup_${DATE}.sql.gz

# Keep only last 30 days
find $BACKUP_DIR -name "backup_*.sql.gz" -mtime +30 -delete
```

**Crontab:**
```bash
0 2 * * * /opt/scripts/backup-db.sh
```

---

## Troubleshooting

### Common Issues

**1. Database connection failed:**
```bash
# Check PostgreSQL is running
sudo systemctl status postgresql

# Test connection
psql -U idsuser -d idsdb -h localhost
```

**2. Port already in use:**
```bash
# Find process using port 8000
sudo lsof -i :8000
# Kill it
sudo kill -9 <PID>
```

**3. Frontend can't connect to backend:**
- Check `VITE_API_URL` in frontend `.env.production`
- Verify CORS settings in backend
- Check nginx proxy configuration

**4. Permission denied errors:**
```bash
# Fix ownership
sudo chown -R www-data:www-data /opt/ids-ips

# Fix permissions
sudo chmod -R 755 /opt/ids-ips
```

---

## Support

For deployment issues:
1. Check logs: `sudo journalctl -u ids-backend -n 100`
2. Nginx logs: `/var/log/nginx/error.log`
3. Application logs: `/var/log/ids-backend.err.log`

---

## Quick Commands Reference

```bash
# Restart backend
sudo systemctl restart ids-backend

# Restart nginx
sudo systemctl restart nginx

# View logs
sudo journalctl -u ids-backend -f

# Database backup
pg_dump -U idsuser idsdb > backup.sql

# Database restore
psql -U idsuser idsdb < backup.sql

# Update application
cd /opt/ids-ips
git pull
cd backend && source venv/bin/activate && pip install -r requirements.txt
cd ../frontend && npm install && npm run build
sudo systemctl restart ids-backend nginx
```
