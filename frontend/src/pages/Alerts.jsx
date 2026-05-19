import React, { useState, useEffect } from 'react'
import {
  Paper, Table, TableBody, TableCell, TableContainer, TableHead, TableRow,
  TablePagination, Chip, Button, Dialog, DialogTitle, DialogContent, CircularProgress,
  Box, Typography, useTheme, IconButton, Tooltip, LinearProgress
} from '@mui/material'
import { Visibility, Refresh, FilterList } from '@mui/icons-material'
import { alertsAPI } from '../services/api'
import toast from 'react-hot-toast'

const Alerts = () => {
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(true)
  const [page, setPage] = useState(0)
  const [rowsPerPage, setRowsPerPage] = useState(25)
  const [total, setTotal] = useState(0)
  const [selectedAlert, setSelectedAlert] = useState(null)
  const [explanationDialog, setExplanationDialog] = useState(false)
  const [explanation, setExplanation] = useState(null)
  const theme = useTheme()

  useEffect(() => {
    loadAlerts()
  }, [page, rowsPerPage])

  const loadAlerts = async () => {
    try {
      setLoading(true)
      const response = await alertsAPI.getAll({
        skip: page * rowsPerPage,
        limit: rowsPerPage,
        sort: 'desc'
      })
      setAlerts(response.data.alerts)
      setTotal(response.data.total)
    } catch (error) {
      toast.error('Failed to load alerts')
    } finally {
      setLoading(false)
    }
  }

  const handleExplain = async (alertId) => {
    try {
      const response = await alertsAPI.getExplanation(alertId)
      setExplanation(response.data)
      setExplanationDialog(true)
    } catch (error) {
      toast.error('Failed to load explanation')
    }
  }

  const getSeverityColor = (severity) => {
    const colors = {
      critical: 'error',
      high: 'warning',
      medium: 'info',
      low: 'success'
    }
    return colors[severity] || 'default'
  }

  return (
    <Box sx={{ p: 4, backgroundColor: theme.palette.mode === 'dark' ? '#0f172a' : '#f8fafc', minHeight: '100vh' }}>
      {/* Header */}
      <Box sx={{ mb: 4, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <Box>
          <Typography variant="h4" fontWeight="bold" gutterBottom sx={{ color: theme.palette.text.primary }}>
            Security Alerts
          </Typography>
          <Typography variant="body2" color="text.secondary">
            Detected security threats and anomalies
          </Typography>
        </Box>
        <Box sx={{ display: 'flex', gap: 2, alignItems: 'center' }}>
          <Box textAlign="right">
            <Typography variant="caption" color="text.secondary">Total Alerts</Typography>
            <Typography variant="h5" fontWeight="bold" sx={{ color: theme.palette.text.primary }}>
              {total}
            </Typography>
          </Box>
          <Tooltip title="Refresh">
            <IconButton 
              onClick={loadAlerts}
              sx={{ 
                backgroundColor: theme.palette.mode === 'dark' ? '#1e293b' : '#ffffff',
                '&:hover': { backgroundColor: theme.palette.mode === 'dark' ? '#334155' : '#f1f5f9' }
              }}
            >
              <Refresh />
            </IconButton>
          </Tooltip>
        </Box>
      </Box>

      <Paper 
        sx={{ 
          backgroundColor: theme.palette.mode === 'dark' ? '#1e293b' : '#ffffff',
          borderRadius: 2,
          overflow: 'hidden',
          boxShadow: theme.palette.mode === 'dark' 
            ? '0 4px 6px rgba(0, 0, 0, 0.3)' 
            : '0 4px 6px rgba(0, 0, 0, 0.1)'
        }}
      >
        <TableContainer>
          <Table>
            <TableHead>
              <TableRow sx={{ backgroundColor: theme.palette.mode === 'dark' ? '#334155' : '#f1f5f9' }}>
                <TableCell sx={{ fontWeight: 'bold', color: theme.palette.text.primary }}>Timestamp</TableCell>
                <TableCell sx={{ fontWeight: 'bold', color: theme.palette.text.primary }}>Severity</TableCell>
                <TableCell sx={{ fontWeight: 'bold', color: theme.palette.text.primary }}>Attack Type</TableCell>
                <TableCell sx={{ fontWeight: 'bold', color: theme.palette.text.primary }}>Source IP</TableCell>
                <TableCell sx={{ fontWeight: 'bold', color: theme.palette.text.primary }}>Sensor</TableCell>
                <TableCell sx={{ fontWeight: 'bold', color: theme.palette.text.primary }}>Confidence</TableCell>
                <TableCell sx={{ fontWeight: 'bold', color: theme.palette.text.primary }}>Actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading ? (
                <TableRow>
                  <TableCell colSpan={7}>
                    <Box sx={{ py: 4, display: 'flex', justifyContent: 'center' }}>
                      <CircularProgress />
                    </Box>
                  </TableCell>
                </TableRow>
              ) : alerts.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7}>
                    <Typography variant="body1" align="center" color="text.secondary" sx={{ py: 4 }}>
                      No alerts found
                    </Typography>
                  </TableCell>
                </TableRow>
              ) : (
                alerts.map((alert) => (
                  <TableRow 
                    key={alert.id}
                    sx={{
                      '&:hover': {
                        backgroundColor: theme.palette.mode === 'dark' ? '#334155' : '#f8fafc'
                      },
                      transition: 'background-color 0.2s'
                    }}
                  >
                    <TableCell sx={{ color: theme.palette.text.primary }}>
                      {new Date(alert.timestamp).toLocaleString()}
                    </TableCell>
                    <TableCell>
                      <Chip
                        label={alert.severity?.toUpperCase()}
                        color={getSeverityColor(alert.severity)}
                        size="small"
                        sx={{ fontWeight: 'bold' }}
                      />
                    </TableCell>
                    <TableCell sx={{ color: theme.palette.text.primary, fontWeight: 500 }}>
                      {alert.attack_type || 'Unknown'}
                    </TableCell>
                    <TableCell sx={{ color: theme.palette.text.primary, fontFamily: 'monospace' }}>
                      {alert.source_ip || 'N/A'}
                    </TableCell>
                    <TableCell sx={{ color: theme.palette.text.secondary }}>
                      {alert.sensor_id}
                    </TableCell>
                    <TableCell>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                        <LinearProgress 
                          variant="determinate" 
                          value={alert.confidence * 100}
                          sx={{ 
                            width: 60,
                            height: 6,
                            borderRadius: 1,
                            backgroundColor: theme.palette.mode === 'dark' ? '#475569' : '#e2e8f0'
                          }}
                        />
                        <Typography variant="body2" sx={{ color: theme.palette.text.primary, minWidth: 45 }}>
                          {(alert.confidence * 100).toFixed(1)}%
                        </Typography>
                      </Box>
                    </TableCell>
                    <TableCell>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<Visibility />}
                        onClick={() => handleExplain(alert.id)}
                        sx={{
                          borderColor: '#667eea',
                          color: '#667eea',
                          '&:hover': {
                            borderColor: '#764ba2',
                            backgroundColor: 'rgba(102, 126, 234, 0.1)'
                          }
                        }}
                      >
                        Explain
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </TableContainer>
        <TablePagination
          component="div"
          count={total}
          page={page}
          onPageChange={(e, newPage) => setPage(newPage)}
          rowsPerPage={rowsPerPage}
          onRowsPerPageChange={(e) => {
            setRowsPerPage(parseInt(e.target.value, 10))
            setPage(0)
          }}
          sx={{ 
            color: theme.palette.text.secondary,
            borderTop: `1px solid ${theme.palette.mode === 'dark' ? '#334155' : '#e2e8f0'}`
          }}
        />
      </Paper>

      {/* Explanation Dialog */}
      <Dialog
        open={explanationDialog}
        onClose={() => setExplanationDialog(false)}
        maxWidth="md"
        fullWidth
        PaperProps={{
          sx: {
            backgroundColor: theme.palette.mode === 'dark' ? '#1e293b' : '#ffffff',
            borderRadius: 2
          }
        }}
      >
        <DialogTitle sx={{ 
          borderBottom: `1px solid ${theme.palette.mode === 'dark' ? '#334155' : '#e2e8f0'}`,
          fontWeight: 'bold',
          color: theme.palette.text.primary
        }}>
          SHAP Explanation
        </DialogTitle>
        <DialogContent sx={{ mt: 2 }}>
          {explanation ? (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
              <Box>
                <Typography variant="subtitle2" color="text.secondary" gutterBottom>
                  Top Contributing Features:
                </Typography>
                {explanation.top_features?.map((feature, index) => (
                  <Paper 
                    key={index}
                    sx={{ 
                      p: 2,
                      mb: 1,
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      backgroundColor: theme.palette.mode === 'dark' ? '#334155' : '#f8fafc',
                      transition: 'transform 0.2s',
                      '&:hover': {
                        transform: 'translateX(4px)'
                      }
                    }}
                  >
                    <Typography variant="body1" fontWeight="500" sx={{ color: theme.palette.text.primary }}>
                      {feature.name}
                    </Typography>
                    <Chip
                      label={feature.value.toFixed(4)}
                      size="small"
                      sx={{
                        backgroundColor: feature.value > 0 ? '#ef4444' : '#10b981',
                        color: 'white',
                        fontWeight: 'bold',
                        fontFamily: 'monospace'
                      }}
                    />
                  </Paper>
                ))}
              </Box>
              <Box 
                sx={{ 
                  p: 2,
                  borderRadius: 1,
                  backgroundColor: theme.palette.mode === 'dark' ? '#334155' : '#f1f5f9'
                }}
              >
                <Typography variant="body2" color="text.secondary" gutterBottom>
                  Model: <strong>{explanation.model_used}</strong>
                </Typography>
                <Typography variant="body2" color="text.secondary">
                  Base Value: <strong>{explanation.base_value?.toFixed(4)}</strong>
                </Typography>
              </Box>
            </Box>
          ) : (
            <Box sx={{ display: 'flex', justifyContent: 'center', py: 4 }}>
              <CircularProgress />
            </Box>
          )}
        </DialogContent>
      </Dialog>
    </Box>
  )
}

export default Alerts
