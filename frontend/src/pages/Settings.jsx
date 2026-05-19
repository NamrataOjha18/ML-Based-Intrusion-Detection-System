import React, { useState } from 'react'
import { Paper, Typography, TextField, Button, Grid, Switch, FormControlLabel, Divider, Select, MenuItem, FormControl, InputLabel, Chip } from '@mui/material'
import { Save, Refresh, Security, Notifications, Cloud, Storage, Speed } from '@mui/icons-material'
import toast from 'react-hot-toast'

const Settings = () => {
  const [settings, setSettings] = useState({
    // Detection Settings
    detectionThreshold: 0.75,
    autoBlock: true,
    blockDuration: 3600,
    alertSeverityMin: 'medium',
    
    // Model Settings
    modelUpdateInterval: 24,
    autoRetrain: true,
    driftThreshold: 0.15,
    minAccuracy: 0.85,
    
    // System Settings
    apiPort: 8000,
    maxConcurrentRequests: 100,
    logLevel: 'info',
    enableMetrics: true,
    
    // Notifications
    emailAlerts: true,
    slackIntegration: false,
    webhookUrl: '',
    alertCooldown: 300,
    
    // Database
    dbBackupEnabled: true,
    backupInterval: 6,
    retentionDays: 30,
    
    // Performance
    cacheEnabled: true,
    cacheTTL: 300,
    batchSize: 32,
    numWorkers: 4
  })

  const handleChange = (field, value) => {
    setSettings(prev => ({ ...prev, [field]: value }))
  }

  const handleSave = () => {
    // In production, this would call an API endpoint
    console.log('Saving settings:', settings)
    toast.success('Settings saved successfully')
  }

  const handleReset = () => {
    toast.info('Settings reset to defaults')
    // Reset logic here
  }

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold text-white">Settings</h1>
          <p className="text-gray-400 mt-1">Configure IDS/IPS system parameters</p>
        </div>
        <div className="flex gap-2">
          <Button
            variant="outlined"
            startIcon={<Refresh />}
            onClick={handleReset}
          >
            Reset
          </Button>
          <Button
            variant="contained"
            color="primary"
            startIcon={<Save />}
            onClick={handleSave}
          >
            Save Changes
          </Button>
        </div>
      </div>

      {/* Detection Settings */}
      <Paper className="p-6 bg-gray-800">
        <div className="flex items-center gap-2 mb-4">
          <Security className="text-blue-400" />
          <Typography variant="h6" className="text-white">
            Detection Settings
          </Typography>
        </div>
        <Grid container spacing={3}>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Detection Threshold"
              type="number"
              value={settings.detectionThreshold}
              onChange={(e) => handleChange('detectionThreshold', parseFloat(e.target.value))}
              inputProps={{ min: 0, max: 1, step: 0.05 }}
              helperText="Minimum confidence score to trigger alert (0-1)"
              className="text-white"
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Block Duration (seconds)"
              type="number"
              value={settings.blockDuration}
              onChange={(e) => handleChange('blockDuration', parseInt(e.target.value))}
              helperText="How long to block detected threats"
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <FormControl fullWidth>
              <InputLabel>Minimum Alert Severity</InputLabel>
              <Select
                value={settings.alertSeverityMin}
                onChange={(e) => handleChange('alertSeverityMin', e.target.value)}
              >
                <MenuItem value="low">Low</MenuItem>
                <MenuItem value="medium">Medium</MenuItem>
                <MenuItem value="high">High</MenuItem>
                <MenuItem value="critical">Critical</MenuItem>
              </Select>
            </FormControl>
          </Grid>
          <Grid item xs={12} md={6}>
            <FormControlLabel
              control={
                <Switch
                  checked={settings.autoBlock}
                  onChange={(e) => handleChange('autoBlock', e.target.checked)}
                  color="primary"
                />
              }
              label="Auto-block detected threats"
              className="text-gray-300"
            />
          </Grid>
        </Grid>
      </Paper>

      {/* Model Settings */}
      <Paper className="p-6 bg-gray-800">
        <div className="flex items-center gap-2 mb-4">
          <Speed className="text-green-400" />
          <Typography variant="h6" className="text-white">
            ML Model Settings
          </Typography>
        </div>
        <Grid container spacing={3}>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Model Update Interval (hours)"
              type="number"
              value={settings.modelUpdateInterval}
              onChange={(e) => handleChange('modelUpdateInterval', parseInt(e.target.value))}
              helperText="Check for model updates every X hours"
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Drift Threshold"
              type="number"
              value={settings.driftThreshold}
              onChange={(e) => handleChange('driftThreshold', parseFloat(e.target.value))}
              inputProps={{ min: 0, max: 1, step: 0.05 }}
              helperText="Trigger retraining when drift exceeds this"
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Minimum Accuracy"
              type="number"
              value={settings.minAccuracy}
              onChange={(e) => handleChange('minAccuracy', parseFloat(e.target.value))}
              inputProps={{ min: 0, max: 1, step: 0.05 }}
              helperText="Minimum acceptable model accuracy"
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <FormControlLabel
              control={
                <Switch
                  checked={settings.autoRetrain}
                  onChange={(e) => handleChange('autoRetrain', e.target.checked)}
                  color="primary"
                />
              }
              label="Auto-retrain on drift detection"
              className="text-gray-300"
            />
          </Grid>
        </Grid>
      </Paper>

      {/* Notifications */}
      <Paper className="p-6 bg-gray-800">
        <div className="flex items-center gap-2 mb-4">
          <Notifications className="text-purple-400" />
          <Typography variant="h6" className="text-white">
            Notifications
          </Typography>
        </div>
        <Grid container spacing={3}>
          <Grid item xs={12} md={6}>
            <FormControlLabel
              control={
                <Switch
                  checked={settings.emailAlerts}
                  onChange={(e) => handleChange('emailAlerts', e.target.checked)}
                  color="primary"
                />
              }
              label="Email Alerts"
              className="text-gray-300"
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <FormControlLabel
              control={
                <Switch
                  checked={settings.slackIntegration}
                  onChange={(e) => handleChange('slackIntegration', e.target.checked)}
                  color="primary"
                />
              }
              label="Slack Integration"
              className="text-gray-300"
            />
          </Grid>
          <Grid item xs={12}>
            <TextField
              fullWidth
              label="Webhook URL"
              value={settings.webhookUrl}
              onChange={(e) => handleChange('webhookUrl', e.target.value)}
              helperText="Custom webhook for alert notifications"
              placeholder="https://hooks.slack.com/services/..."
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Alert Cooldown (seconds)"
              type="number"
              value={settings.alertCooldown}
              onChange={(e) => handleChange('alertCooldown', parseInt(e.target.value))}
              helperText="Minimum time between repeat alerts"
            />
          </Grid>
        </Grid>
      </Paper>

      {/* Database Settings */}
      <Paper className="p-6 bg-gray-800">
        <div className="flex items-center gap-2 mb-4">
          <Storage className="text-orange-400" />
          <Typography variant="h6" className="text-white">
            Database & Storage
          </Typography>
        </div>
        <Grid container spacing={3}>
          <Grid item xs={12} md={6}>
            <FormControlLabel
              control={
                <Switch
                  checked={settings.dbBackupEnabled}
                  onChange={(e) => handleChange('dbBackupEnabled', e.target.checked)}
                  color="primary"
                />
              }
              label="Automatic Backups"
              className="text-gray-300"
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Backup Interval (hours)"
              type="number"
              value={settings.backupInterval}
              onChange={(e) => handleChange('backupInterval', parseInt(e.target.value))}
              disabled={!settings.dbBackupEnabled}
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Data Retention (days)"
              type="number"
              value={settings.retentionDays}
              onChange={(e) => handleChange('retentionDays', parseInt(e.target.value))}
              helperText="Keep alerts and logs for X days"
            />
          </Grid>
        </Grid>
      </Paper>

      {/* Performance */}
      <Paper className="p-6 bg-gray-800">
        <div className="flex items-center gap-2 mb-4">
          <Cloud className="text-cyan-400" />
          <Typography variant="h6" className="text-white">
            Performance & Optimization
          </Typography>
        </div>
        <Grid container spacing={3}>
          <Grid item xs={12} md={6}>
            <FormControlLabel
              control={
                <Switch
                  checked={settings.cacheEnabled}
                  onChange={(e) => handleChange('cacheEnabled', e.target.checked)}
                  color="primary"
                />
              }
              label="Enable Caching"
              className="text-gray-300"
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Cache TTL (seconds)"
              type="number"
              value={settings.cacheTTL}
              onChange={(e) => handleChange('cacheTTL', parseInt(e.target.value))}
              disabled={!settings.cacheEnabled}
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Batch Size"
              type="number"
              value={settings.batchSize}
              onChange={(e) => handleChange('batchSize', parseInt(e.target.value))}
              helperText="Inference batch size"
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Worker Threads"
              type="number"
              value={settings.numWorkers}
              onChange={(e) => handleChange('numWorkers', parseInt(e.target.value))}
              helperText="Number of parallel workers"
            />
          </Grid>
          <Grid item xs={12} md={6}>
            <FormControlLabel
              control={
                <Switch
                  checked={settings.enableMetrics}
                  onChange={(e) => handleChange('enableMetrics', e.target.checked)}
                  color="primary"
                />
              }
              label="Enable Metrics Collection"
              className="text-gray-300"
            />
          </Grid>
        </Grid>
      </Paper>

      {/* System Info */}
      <Paper className="p-6 bg-gray-800">
        <Typography variant="h6" className="text-white mb-4">
          System Information
        </Typography>
        <Grid container spacing={2}>
          <Grid item xs={12} md={6}>
            <div className="flex justify-between text-gray-300 mb-2">
              <span>API Version:</span>
              <Chip label="v1.0.0" color="primary" size="small" />
            </div>
            <div className="flex justify-between text-gray-300 mb-2">
              <span>Database:</span>
              <Chip label="PostgreSQL 14" color="success" size="small" />
            </div>
          </Grid>
          <Grid item xs={12} md={6}>
            <div className="flex justify-between text-gray-300 mb-2">
              <span>Redis Cache:</span>
              <Chip label="Connected" color="success" size="small" />
            </div>
            <div className="flex justify-between text-gray-300 mb-2">
              <span>Active Models:</span>
              <Chip label="3 deployed" color="info" size="small" />
            </div>
          </Grid>
        </Grid>
      </Paper>
    </div>
  )
}

export default Settings
