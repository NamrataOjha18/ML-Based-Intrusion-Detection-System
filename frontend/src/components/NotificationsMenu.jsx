import React, { useState, useEffect } from 'react'
import {
  IconButton,
  Badge,
  Menu,
  MenuItem,
  Typography,
  Box,
  Divider,
  Chip,
  ListItemText,
  Alert
} from '@mui/material'
import { Notifications, Warning, Error, Info, CheckCircle } from '@mui/icons-material'
import { alertsAPI } from '../services/api'
import { useNavigate } from 'react-router-dom'

const NotificationsMenu = () => {
  const [anchorEl, setAnchorEl] = useState(null)
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const navigate = useNavigate()

  // Fetch recent alerts
  const fetchAlerts = async () => {
    try {
      setLoading(true)
      setError(null)
      const response = await alertsAPI.getLive(5) // Get 5 most recent alerts
      setAlerts(response.data.alerts || [])
    } catch (err) {
      console.error('Error fetching alerts:', err)
      setError('Failed to load notifications')
    } finally {
      setLoading(false)
    }
  }

  // Fetch alerts on mount and set up polling
  useEffect(() => {
    fetchAlerts()
    const interval = setInterval(fetchAlerts, 10000) // Poll every 10 seconds
    return () => clearInterval(interval)
  }, [])

  const handleOpen = (event) => {
    setAnchorEl(event.currentTarget)
    fetchAlerts() // Refresh when opening
  }

  const handleClose = () => {
    setAnchorEl(null)
  }

  const handleAlertClick = (alertId) => {
    handleClose()
    navigate(`/alerts?highlight=${alertId}`)
  }

  const handleViewAll = () => {
    handleClose()
    navigate('/alerts')
  }

  const getSeverityColor = (severity) => {
    const colors = {
      critical: '#dc2626',
      high: '#ea580c',
      medium: '#f59e0b',
      low: '#3b82f6'
    }
    return colors[severity?.toLowerCase()] || '#6b7280'
  }

  const getSeverityIcon = (severity) => {
    const sev = severity?.toLowerCase()
    if (sev === 'critical') return <Error fontSize="small" />
    if (sev === 'high') return <Warning fontSize="small" />
    if (sev === 'medium') return <Info fontSize="small" />
    return <CheckCircle fontSize="small" />
  }

  const getTimeAgo = (timestamp) => {
    const now = new Date()
    const alertTime = new Date(timestamp)
    const diffMs = now - alertTime
    const diffMins = Math.floor(diffMs / 60000)
    
    if (diffMins < 1) return 'Just now'
    if (diffMins < 60) return `${diffMins}m ago`
    const diffHours = Math.floor(diffMins / 60)
    if (diffHours < 24) return `${diffHours}h ago`
    return `${Math.floor(diffHours / 24)}d ago`
  }

  return (
    <>
      <IconButton color="inherit" onClick={handleOpen}>
        <Badge badgeContent={alerts.length} color="error">
          <Notifications />
        </Badge>
      </IconButton>

      <Menu
        anchorEl={anchorEl}
        open={Boolean(anchorEl)}
        onClose={handleClose}
        PaperProps={{
          elevation: 8,
          sx: {
            mt: 1.5,
            width: 380,
            maxHeight: 500,
            borderRadius: 2,
            overflow: 'visible',
            '&:before': {
              content: '""',
              display: 'block',
              position: 'absolute',
              top: 0,
              right: 60,
              width: 10,
              height: 10,
              bgcolor: 'background.paper',
              transform: 'translateY(-50%) rotate(45deg)',
              zIndex: 0,
            },
          },
        }}
        transformOrigin={{ horizontal: 'right', vertical: 'top' }}
        anchorOrigin={{ horizontal: 'right', vertical: 'bottom' }}
      >
        {/* Header */}
        <Box sx={{ px: 2, py: 1.5, borderBottom: '1px solid', borderColor: 'divider' }}>
          <Typography variant="h6" fontWeight="bold">
            Notifications
          </Typography>
          <Typography variant="caption" color="text.secondary">
            {alerts.length} recent {alerts.length === 1 ? 'alert' : 'alerts'}
          </Typography>
        </Box>

        {/* Error State */}
        {error && (
          <Box sx={{ p: 2 }}>
            <Alert severity="error" variant="outlined">
              {error}
            </Alert>
          </Box>
        )}

        {/* Loading State */}
        {loading && !alerts.length && (
          <Box sx={{ p: 3, textAlign: 'center' }}>
            <Typography variant="body2" color="text.secondary">
              Loading notifications...
            </Typography>
          </Box>
        )}

        {/* Empty State */}
        {!loading && !error && alerts.length === 0 && (
          <Box sx={{ p: 3, textAlign: 'center' }}>
            <CheckCircle sx={{ fontSize: 48, color: 'success.main', mb: 1 }} />
            <Typography variant="body2" color="text.secondary">
              No recent alerts
            </Typography>
            <Typography variant="caption" color="text.secondary">
              Your system is secure
            </Typography>
          </Box>
        )}

        {/* Alerts List */}
        {alerts.map((alert, index) => (
          <React.Fragment key={alert.id}>
            {index > 0 && <Divider />}
            <MenuItem
              onClick={() => handleAlertClick(alert.id)}
              sx={{
                py: 1.5,
                px: 2,
                alignItems: 'flex-start',
                '&:hover': {
                  bgcolor: 'action.hover',
                },
              }}
            >
              <Box
                sx={{
                  mr: 1.5,
                  mt: 0.5,
                  color: getSeverityColor(alert.severity),
                }}
              >
                {getSeverityIcon(alert.severity)}
              </Box>
              <ListItemText
                primary={
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 0.5 }}>
                    <Typography variant="body2" fontWeight="600" sx={{ flex: 1 }}>
                      {alert.attack_type || 'Security Alert'}
                    </Typography>
                    <Chip
                      label={alert.severity || 'medium'}
                      size="small"
                      sx={{
                        height: 20,
                        fontSize: '0.7rem',
                        bgcolor: getSeverityColor(alert.severity),
                        color: 'white',
                        fontWeight: 'bold',
                      }}
                    />
                  </Box>
                }
                secondary={
                  <Box>
                    <Typography variant="caption" color="text.secondary" display="block">
                      {alert.source_ip && `From: ${alert.source_ip}`}
                      {alert.source_ip && alert.dest_ip && ' → '}
                      {alert.dest_ip && `${alert.dest_ip}`}
                    </Typography>
                    <Typography variant="caption" color="text.secondary" sx={{ fontStyle: 'italic' }}>
                      {getTimeAgo(alert.timestamp)}
                    </Typography>
                  </Box>
                }
              />
            </MenuItem>
          </React.Fragment>
        ))}

        {/* Footer */}
        {alerts.length > 0 && (
          <>
            <Divider />
            <MenuItem
              onClick={handleViewAll}
              sx={{
                justifyContent: 'center',
                py: 1.5,
                color: 'primary.main',
                fontWeight: 600,
              }}
            >
              View All Alerts
            </MenuItem>
          </>
        )}
      </Menu>
    </>
  )
}

export default NotificationsMenu
