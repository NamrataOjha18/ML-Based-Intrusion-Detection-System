import React, { useState, useEffect } from 'react'
import { 
  Box, Grid, Paper, Typography, CircularProgress, Card, CardContent,
  Chip, useTheme, alpha
} from '@mui/material'
import { 
  BarChart, Bar, LineChart, Line, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer 
} from 'recharts'
import { 
  Warning, TrendingUp, Security, Speed
} from '@mui/icons-material'
import { alertsAPI } from '../services/api'
import toast from 'react-hot-toast'

const COLORS = ['#ef4444', '#f59e0b', '#10b981', '#3b82f6', '#8b5cf6']

const Dashboard = () => {
  const [loading, setLoading] = useState(true)
  const [stats, setStats] = useState(null)
  const [liveAlerts, setLiveAlerts] = useState([])
  const theme = useTheme()

  useEffect(() => {
    loadDashboardData()
    const interval = setInterval(loadLiveAlerts, 5000) // Update every 5s
    return () => clearInterval(interval)
  }, [])

  const loadDashboardData = async () => {
    try {
      const response = await alertsAPI.getStats(24)
      setStats(response.data)
      setLoading(false)
    } catch (error) {
      toast.error('Failed to load dashboard data')
      setLoading(false)
    }
  }

  const loadLiveAlerts = async () => {
    try {
      const response = await alertsAPI.getLive(10)
      setLiveAlerts(response.data.alerts)
    } catch (error) {
      console.error('Failed to load live alerts:', error)
    }
  }

  if (loading) {
    return (
      <Box display="flex" justifyContent="center" alignItems="center" height="100vh">
        <CircularProgress size={60} />
      </Box>
    )
  }

  // Transform data for charts
  const severityData = stats?.by_severity ? Object.entries(stats.by_severity).map(([name, value]) => ({
    name: name.toUpperCase(),
    value
  })) : []

  const attackTypeData = stats?.by_attack_type ? Object.entries(stats.by_attack_type).map(([name, value]) => ({
    name,
    count: value
  })).slice(0, 10) : []

  const hourlyData = stats?.hourly_trend || []

  return (
    <Box sx={{ p: 4, backgroundColor: theme.palette.mode === 'dark' ? '#0f172a' : '#f8fafc', minHeight: '100vh' }}>
      {/* Header */}
      <Box sx={{ mb: 4 }}>
        <Typography variant="h4" fontWeight="bold" gutterBottom sx={{ color: theme.palette.text.primary }}>
          Dashboard
        </Typography>
        <Typography variant="body2" color="text.secondary">
          Real-time intrusion detection monitoring - Last 24 hours
        </Typography>
      </Box>

      {/* Stats Cards */}
      <Grid container spacing={3} sx={{ mb: 4 }}>
        <Grid item xs={12} sm={6} md={3}>
          <Card 
            sx={{ 
              background: 'linear-gradient(135deg, #ef4444 0%, #dc2626 100%)',
              color: 'white',
              boxShadow: '0 8px 16px rgba(239, 68, 68, 0.3)',
              transition: 'transform 0.2s',
              '&:hover': { transform: 'translateY(-4px)' }
            }}
          >
            <CardContent>
              <Box display="flex" justifyContent="space-between" alignItems="center">
                <Box>
                  <Typography variant="h6" sx={{ opacity: 0.9, mb: 1 }}>Critical</Typography>
                  <Typography variant="h3" fontWeight="bold">
                    {stats?.by_severity?.critical || 0}
                  </Typography>
                </Box>
                <Warning sx={{ fontSize: 48, opacity: 0.5 }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <Card 
            sx={{ 
              background: 'linear-gradient(135deg, #f59e0b 0%, #d97706 100%)',
              color: 'white',
              boxShadow: '0 8px 16px rgba(245, 158, 11, 0.3)',
              transition: 'transform 0.2s',
              '&:hover': { transform: 'translateY(-4px)' }
            }}
          >
            <CardContent>
              <Box display="flex" justifyContent="space-between" alignItems="center">
                <Box>
                  <Typography variant="h6" sx={{ opacity: 0.9, mb: 1 }}>High</Typography>
                  <Typography variant="h3" fontWeight="bold">
                    {stats?.by_severity?.high || 0}
                  </Typography>
                </Box>
                <TrendingUp sx={{ fontSize: 48, opacity: 0.5 }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <Card 
            sx={{ 
              background: 'linear-gradient(135deg, #eab308 0%, #ca8a04 100%)',
              color: 'white',
              boxShadow: '0 8px 16px rgba(234, 179, 8, 0.3)',
              transition: 'transform 0.2s',
              '&:hover': { transform: 'translateY(-4px)' }
            }}
          >
            <CardContent>
              <Box display="flex" justifyContent="space-between" alignItems="center">
                <Box>
                  <Typography variant="h6" sx={{ opacity: 0.9, mb: 1 }}>Medium</Typography>
                  <Typography variant="h3" fontWeight="bold">
                    {stats?.by_severity?.medium || 0}
                  </Typography>
                </Box>
                <Speed sx={{ fontSize: 48, opacity: 0.5 }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <Card 
            sx={{ 
              background: 'linear-gradient(135deg, #3b82f6 0%, #2563eb 100%)',
              color: 'white',
              boxShadow: '0 8px 16px rgba(59, 130, 246, 0.3)',
              transition: 'transform 0.2s',
              '&:hover': { transform: 'translateY(-4px)' }
            }}
          >
            <CardContent>
              <Box display="flex" justifyContent="space-between" alignItems="center">
                <Box>
                  <Typography variant="h6" sx={{ opacity: 0.9, mb: 1 }}>Low</Typography>
                  <Typography variant="h3" fontWeight="bold">
                    {stats?.by_severity?.low || 0}
                  </Typography>
                </Box>
                <Security sx={{ fontSize: 48, opacity: 0.5 }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Charts */}
      <Grid container spacing={3}>
        {/* Severity Distribution */}
        <Grid item xs={12} md={4}>
          <Paper 
            sx={{ 
              p: 3,
              backgroundColor: theme.palette.mode === 'dark' ? '#1e293b' : '#ffffff',
              borderRadius: 2,
              boxShadow: theme.palette.mode === 'dark' 
                ? '0 4px 6px rgba(0, 0, 0, 0.3)' 
                : '0 4px 6px rgba(0, 0, 0, 0.1)'
            }}
          >
            <Typography variant="h6" fontWeight="bold" gutterBottom sx={{ color: theme.palette.text.primary }}>
              Severity Distribution
            </Typography>
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie
                  data={severityData}
                  cx="50%"
                  cy="50%"
                  labelLine={false}
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={80}
                  fill="#8884d8"
                  dataKey="value"
                >
                  {severityData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip 
                  contentStyle={{ 
                    backgroundColor: theme.palette.mode === 'dark' ? '#1f2937' : '#ffffff',
                    border: 'none',
                    borderRadius: 8,
                    boxShadow: '0 4px 6px rgba(0, 0, 0, 0.1)'
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </Paper>
        </Grid>

        {/* Attack Types */}
        <Grid item xs={12} md={8}>
          <Paper 
            sx={{ 
              p: 3,
              backgroundColor: theme.palette.mode === 'dark' ? '#1e293b' : '#ffffff',
              borderRadius: 2,
              boxShadow: theme.palette.mode === 'dark' 
                ? '0 4px 6px rgba(0, 0, 0, 0.3)' 
                : '0 4px 6px rgba(0, 0, 0, 0.1)'
            }}
          >
            <Typography variant="h6" fontWeight="bold" gutterBottom sx={{ color: theme.palette.text.primary }}>
              Top Attack Types
            </Typography>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={attackTypeData}>
                <CartesianGrid strokeDasharray="3 3" stroke={theme.palette.mode === 'dark' ? '#374151' : '#e5e7eb'} />
                <XAxis 
                  dataKey="name" 
                  stroke={theme.palette.text.secondary}
                  style={{ fontSize: 12 }}
                />
                <YAxis stroke={theme.palette.text.secondary} />
                <Tooltip 
                  contentStyle={{ 
                    backgroundColor: theme.palette.mode === 'dark' ? '#1f2937' : '#ffffff',
                    border: 'none',
                    borderRadius: 8,
                    boxShadow: '0 4px 6px rgba(0, 0, 0, 0.1)'
                  }}
                />
                <Bar dataKey="count" fill="#667eea" radius={[8, 8, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </Paper>
        </Grid>

        {/* Hourly Trend */}
        <Grid item xs={12}>
          <Paper 
            sx={{ 
              p: 3,
              backgroundColor: theme.palette.mode === 'dark' ? '#1e293b' : '#ffffff',
              borderRadius: 2,
              boxShadow: theme.palette.mode === 'dark' 
                ? '0 4px 6px rgba(0, 0, 0, 0.3)' 
                : '0 4px 6px rgba(0, 0, 0, 0.1)'
            }}
          >
            <Typography variant="h6" fontWeight="bold" gutterBottom sx={{ color: theme.palette.text.primary }}>
              Alert Timeline (24h)
            </Typography>
            <ResponsiveContainer width="100%" height={300}>
              <LineChart data={hourlyData}>
                <CartesianGrid strokeDasharray="3 3" stroke={theme.palette.mode === 'dark' ? '#374151' : '#e5e7eb'} />
                <XAxis 
                  dataKey="hour" 
                  stroke={theme.palette.text.secondary}
                  tickFormatter={(value) => new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                  style={{ fontSize: 12 }}
                />
                <YAxis stroke={theme.palette.text.secondary} />
                <Tooltip 
                  contentStyle={{ 
                    backgroundColor: theme.palette.mode === 'dark' ? '#1f2937' : '#ffffff',
                    border: 'none',
                    borderRadius: 8,
                    boxShadow: '0 4px 6px rgba(0, 0, 0, 0.1)'
                  }}
                  labelFormatter={(value) => new Date(value).toLocaleString()}
                />
                <Legend />
                <Line type="monotone" dataKey="count" stroke="#8b5cf6" strokeWidth={3} name="Alerts" dot={{ r: 4 }} />
              </LineChart>
            </ResponsiveContainer>
          </Paper>
        </Grid>

        {/* Live Alert Stream */}
        <Grid item xs={12}>
          <Paper 
            sx={{ 
              p: 3,
              backgroundColor: theme.palette.mode === 'dark' ? '#1e293b' : '#ffffff',
              borderRadius: 2,
              boxShadow: theme.palette.mode === 'dark' 
                ? '0 4px 6px rgba(0, 0, 0, 0.3)' 
                : '0 4px 6px rgba(0, 0, 0, 0.1)'
            }}
          >
            <Box display="flex" alignItems="center" gap={2} mb={3}>
              <Typography variant="h6" fontWeight="bold" sx={{ color: theme.palette.text.primary }}>
                Live Alert Stream
              </Typography>
              <Box sx={{ position: 'relative', display: 'inline-flex' }}>
                <Box
                  sx={{
                    width: 12,
                    height: 12,
                    borderRadius: '50%',
                    backgroundColor: '#10b981',
                    animation: 'pulse 2s cubic-bezier(0.4, 0, 0.6, 1) infinite',
                    '@keyframes pulse': {
                      '0%, 100%': { opacity: 1 },
                      '50%': { opacity: 0.5 }
                    }
                  }}
                />
              </Box>
            </Box>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              {liveAlerts.map((alert, index) => (
                <Paper 
                  key={index}
                  sx={{ 
                    p: 2,
                    backgroundColor: theme.palette.mode === 'dark' ? '#334155' : '#f8fafc',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    transition: 'all 0.2s',
                    '&:hover': {
                      backgroundColor: theme.palette.mode === 'dark' ? '#475569' : '#e2e8f0',
                      transform: 'translateX(4px)'
                    }
                  }}
                >
                  <Box display="flex" alignItems="center" gap={2}>
                    <Chip
                      label={alert.severity?.toUpperCase()}
                      size="small"
                      sx={{
                        backgroundColor: 
                          alert.severity === 'critical' ? '#ef4444' :
                          alert.severity === 'high' ? '#f59e0b' :
                          alert.severity === 'medium' ? '#eab308' : '#3b82f6',
                        color: 'white',
                        fontWeight: 'bold'
                      }}
                    />
                    <Box>
                      <Typography variant="body1" fontWeight="500" sx={{ color: theme.palette.text.primary }}>
                        {alert.attack_type || 'Unknown'}
                      </Typography>
                      <Typography variant="body2" color="text.secondary">
                        {alert.sensor_id}
                      </Typography>
                    </Box>
                  </Box>
                  <Box textAlign="right">
                    <Typography variant="body1" fontWeight="500" sx={{ color: theme.palette.text.primary }}>
                      {(alert.confidence * 100).toFixed(1)}%
                    </Typography>
                    <Typography variant="caption" color="text.secondary">
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </Typography>
                  </Box>
                </Paper>
              ))}
            </Box>
          </Paper>
        </Grid>
      </Grid>
    </Box>
  )
}

export default Dashboard
