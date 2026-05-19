import React from 'react'
import { Link, useLocation } from 'react-router-dom'
import { 
  Dashboard as DashboardIcon,
  Warning,
  Psychology,
  CloudSync,
  Settings as SettingsIcon,
  Science,
  Security,
  Shield,
  NetworkCheck
} from '@mui/icons-material'
import { Box, List, ListItem, ListItemIcon, ListItemText, Divider, Typography, useTheme } from '@mui/material'

const Sidebar = ({ open, setOpen }) => {
  const location = useLocation()
  const theme = useTheme()

  const menuItems = [
    { name: 'Dashboard', path: '/dashboard', icon: DashboardIcon, color: '#3b82f6' },
    { name: 'Live Traffic', path: '/traffic', icon: NetworkCheck, color: '#06b6d4' },
    { name: 'Alerts', path: '/alerts', icon: Warning, color: '#ef4444' },
    { name: 'Threat Response', path: '/threat-response', icon: Shield, color: '#dc2626' },
    { name: 'Models', path: '/models', icon: Psychology, color: '#8b5cf6' },
    { name: 'RL Sandbox', path: '/rl-sandbox', icon: Science, color: '#10b981' },
    { name: 'FL Fleet', path: '/fl-fleet', icon: CloudSync, color: '#f59e0b' },
    { name: 'Settings', path: '/settings', icon: SettingsIcon, color: '#6b7280' },
  ]

  return (
    <Box
      sx={{
        width: open ? 280 : 0,
        minWidth: open ? 280 : 0,
        transition: 'all 0.3s cubic-bezier(0.4, 0, 0.2, 1)',
        overflow: 'hidden',
        backgroundColor: theme.palette.mode === 'dark' ? '#1e293b' : '#ffffff',
        borderRight: open ? `1px solid ${theme.palette.mode === 'dark' ? '#334155' : '#e2e8f0'}` : 'none',
        display: 'flex',
        flexDirection: 'column',
        height: '100vh',
        flexShrink: 0,
      }}
    >
      {/* Logo Section */}
      <Box 
        sx={{ 
          p: 3,
          display: 'flex',
          alignItems: 'center',
          gap: 2,
          borderBottom: `1px solid ${theme.palette.mode === 'dark' ? '#334155' : '#e2e8f0'}`,
        }}
      >
        <Box
          sx={{
            width: 48,
            height: 48,
            borderRadius: 2,
            background: 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            boxShadow: '0 4px 12px rgba(102, 126, 234, 0.4)',
          }}
        >
          <Security sx={{ color: 'white', fontSize: 28 }} />
        </Box>
        <Box>
          <Typography variant="h6" fontWeight="bold" sx={{ color: theme.palette.text.primary }}>
            IDS/IPS
          </Typography>
          <Typography variant="caption" color="text.secondary">
            Security Platform
          </Typography>
        </Box>
      </Box>

      {/* Navigation Menu */}
      <Box sx={{ flex: 1, overflowY: 'auto', py: 2 }}>
        <List sx={{ px: 2 }}>
          {menuItems.map((item) => {
            const Icon = item.icon
            const isActive = location.pathname === item.path
            
            return (
              <ListItem
                key={item.path}
                component={Link}
                to={item.path}
                sx={{
                  mb: 0.5,
                  borderRadius: 2,
                  transition: 'all 0.2s',
                  backgroundColor: isActive 
                    ? (theme.palette.mode === 'dark' ? 'rgba(102, 126, 234, 0.15)' : 'rgba(102, 126, 234, 0.1)')
                    : 'transparent',
                  borderLeft: isActive ? `4px solid ${item.color}` : '4px solid transparent',
                  '&:hover': {
                    backgroundColor: theme.palette.mode === 'dark' ? '#334155' : '#f1f5f9',
                    transform: 'translateX(4px)',
                  },
                  textDecoration: 'none',
                }}
              >
                <ListItemIcon sx={{ minWidth: 40 }}>
                  <Icon 
                    sx={{ 
                      color: isActive ? item.color : theme.palette.text.secondary,
                      fontSize: 24
                    }} 
                  />
                </ListItemIcon>
                <ListItemText 
                  primary={item.name}
                  primaryTypographyProps={{
                    fontWeight: isActive ? 700 : 500,
                    color: isActive ? theme.palette.text.primary : theme.palette.text.secondary,
                    fontSize: '0.95rem'
                  }}
                />
              </ListItem>
            )
          })}
        </List>
      </Box>

      {/* Footer */}
      <Box 
        sx={{ 
          p: 2,
          borderTop: `1px solid ${theme.palette.mode === 'dark' ? '#334155' : '#e2e8f0'}`,
        }}
      >
        <Typography variant="caption" color="text.secondary" align="center" display="block">
          Version 1.0.0
        </Typography>
        <Typography variant="caption" color="text.secondary" align="center" display="block">
          © 2025 IDS/IPS System
        </Typography>
      </Box>
    </Box>
  )
}

export default Sidebar
