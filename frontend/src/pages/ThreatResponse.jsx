import { useState, useEffect } from 'react';
import {
  Box,
  Card,
  CardContent,
  Typography,
  Grid,
  Button,
  TextField,
  Select,
  MenuItem,
  FormControl,
  InputLabel,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Paper,
  Chip,
  IconButton,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Alert,
  Tabs,
  Tab,
  LinearProgress,
  Tooltip
} from '@mui/material';
import {
  Block as BlockIcon,
  CheckCircle as CheckCircleIcon,
  Warning as WarningIcon,
  Error as ErrorIcon,
  Security as SecurityIcon,
  RemoveCircle as RemoveCircleIcon,
  Add as AddIcon,
  Refresh as RefreshIcon,
  Download as DownloadIcon,
  Delete as DeleteIcon,
  Shield as ShieldIcon
} from '@mui/icons-material';
import { threatResponseAPI } from '../services/api';

export default function ThreatResponse() {
  const [tabValue, setTabValue] = useState(0);
  const [blockedIPs, setBlockedIPs] = useState([]);
  const [blockHistory, setBlockHistory] = useState([]);
  const [stats, setStats] = useState({});
  const [attackTypes, setAttackTypes] = useState({});
  const [loading, setLoading] = useState(false);
  
  // Block dialog
  const [blockDialogOpen, setBlockDialogOpen] = useState(false);
  const [blockForm, setBlockForm] = useState({
    ip: '',
    action: 'BLOCK_BIDIRECTIONAL',
    duration: 'TEMPORARY_1HOUR',
    reason: '',
    severity: 'high'
  });
  
  // Reputation dialog
  const [reputationDialogOpen, setReputationDialogOpen] = useState(false);
  const [selectedIP, setSelectedIP] = useState(null);
  const [ipReputation, setIPReputation] = useState(null);
  
  // Alert state
  const [alert, setAlert] = useState({ show: false, message: '', severity: 'info' });

  useEffect(() => {
    loadData();
    loadAttackTypes();
    
    // Auto-refresh every 30 seconds
    const interval = setInterval(loadData, 30000);
    return () => clearInterval(interval);
  }, []);

  const loadData = async () => {
    setLoading(true);
    try {
      const [blockedRes, statsRes, historyRes] = await Promise.all([
        threatResponseAPI.getBlocked(),
        threatResponseAPI.getStats(),
        threatResponseAPI.getHistory(50)
      ]);
      
      setBlockedIPs(blockedRes.data);
      setStats(statsRes.data);
      setBlockHistory(historyRes.data.history || []);
    } catch (error) {
      console.error('Error loading data:', error);
      showAlert('Failed to load data', 'error');
    }
    setLoading(false);
  };

  const loadAttackTypes = async () => {
    try {
      const res = await threatResponseAPI.getAttackTypes();
      setAttackTypes(res.data);
    } catch (error) {
      console.error('Error loading attack types:', error);
    }
  };

  const handleBlockIP = async () => {
    try {
      await threatResponseAPI.blockIP(blockForm);
      showAlert(`IP ${blockForm.ip} blocked successfully`, 'success');
      setBlockDialogOpen(false);
      setBlockForm({
        ip: '',
        action: 'BLOCK_BIDIRECTIONAL',
        duration: 'TEMPORARY_1HOUR',
        reason: '',
        severity: 'high'
      });
      loadData();
    } catch (error) {
      showAlert('Failed to block IP: ' + (error.response?.data?.detail || error.message), 'error');
    }
  };

  const handleUnblockIP = async (ip) => {
    try {
      await threatResponseAPI.unblockIP({ ip });
      showAlert(`IP ${ip} unblocked successfully`, 'success');
      loadData();
    } catch (error) {
      showAlert('Failed to unblock IP: ' + (error.response?.data?.detail || error.message), 'error');
    }
  };

  const handleIsolateIP = async (ip) => {
    try {
      await threatResponseAPI.isolateIP(ip);
      showAlert(`IP ${ip} isolated successfully`, 'success');
      loadData();
    } catch (error) {
      showAlert('Failed to isolate IP: ' + (error.response?.data?.detail || error.message), 'error');
    }
  };

  const handleCheckReputation = async (ip) => {
    try {
      const res = await threatResponseAPI.getReputation(ip);
      setIPReputation(res.data);
      setSelectedIP(ip);
      setReputationDialogOpen(true);
    } catch (error) {
      showAlert('Failed to get reputation: ' + (error.response?.data?.detail || error.message), 'error');
    }
  };

  const handleCleanup = async () => {
    try {
      await threatResponseAPI.cleanup();
      showAlert('Expired blocks cleaned up', 'success');
      loadData();
    } catch (error) {
      showAlert('Cleanup failed: ' + (error.response?.data?.detail || error.message), 'error');
    }
  };

  const handleClearAll = async () => {
    if (!window.confirm('Are you sure you want to clear ALL blocks? This is an emergency action!')) {
      return;
    }
    
    try {
      await threatResponseAPI.clearAll();
      showAlert('All blocks cleared', 'warning');
      loadData();
    } catch (error) {
      showAlert('Clear all failed: ' + (error.response?.data?.detail || error.message), 'error');
    }
  };

  const getSeverityColor = (severity) => {
    const colors = {
      critical: 'error',
      high: 'warning',
      medium: 'info',
      low: 'success'
    };
    return colors[severity] || 'default';
  };

  const getSeverityIcon = (severity) => {
    const icons = {
      critical: <ErrorIcon />,
      high: <WarningIcon />,
      medium: <WarningIcon />,
      low: <CheckCircleIcon />
    };
    return icons[severity] || <SecurityIcon />;
  };

  const showAlert = (message, severity = 'info') => {
    setAlert({ show: true, message, severity });
    setTimeout(() => setAlert({ show: false, message: '', severity: 'info' }), 5000);
  };

  return (
    <Box>
      {/* Header */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography variant="h4" sx={{ fontWeight: 700 }}>
          <ShieldIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
          Threat Response & IP Management
        </Typography>
        <Box>
          <Button
            variant="outlined"
            startIcon={<RefreshIcon />}
            onClick={loadData}
            sx={{ mr: 1 }}
          >
            Refresh
          </Button>
          <Button
            variant="contained"
            startIcon={<BlockIcon />}
            onClick={() => setBlockDialogOpen(true)}
          >
            Block IP
          </Button>
        </Box>
      </Box>

      {/* Alert */}
      {alert.show && (
        <Alert severity={alert.severity} sx={{ mb: 2 }} onClose={() => setAlert({ show: false })}>
          {alert.message}
        </Alert>
      )}

      {/* Statistics Cards */}
      <Grid container spacing={3} sx={{ mb: 3 }}>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>Total Blocks</Typography>
              <Typography variant="h3">{stats.total_blocks || 0}</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>Currently Blocked</Typography>
              <Typography variant="h3" color="error">{stats.currently_blocked || 0}</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>High Severity</Typography>
              <Typography variant="h3" color="warning">{stats.severity_high || 0}</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>Critical Threats</Typography>
              <Typography variant="h3" color="error">{stats.severity_critical || 0}</Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Tabs */}
      <Card>
        <Tabs value={tabValue} onChange={(e, v) => setTabValue(v)}>
          <Tab label="Blocked IPs" />
          <Tab label="Block History" />
          <Tab label="Attack Types" />
          <Tab label="Maintenance" />
        </Tabs>

        {loading && <LinearProgress />}

        {/* Tab 0: Blocked IPs */}
        {tabValue === 0 && (
          <CardContent>
            <TableContainer component={Paper}>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>IP Address</TableCell>
                    <TableCell>Action</TableCell>
                    <TableCell>Severity</TableCell>
                    <TableCell>Reason</TableCell>
                    <TableCell>Blocked At</TableCell>
                    <TableCell>Expires</TableCell>
                    <TableCell>Actions</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {blockedIPs.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={7} align="center">
                        <Typography color="textSecondary">No blocked IPs</Typography>
                      </TableCell>
                    </TableRow>
                  ) : (
                    blockedIPs.map((blocked) => (
                      <TableRow key={blocked.ip}>
                        <TableCell>
                          <Typography variant="body2" fontWeight="bold">{blocked.ip}</Typography>
                        </TableCell>
                        <TableCell>
                          <Chip label={blocked.action} size="small" />
                        </TableCell>
                        <TableCell>
                          <Chip
                            icon={getSeverityIcon(blocked.severity)}
                            label={blocked.severity.toUpperCase()}
                            color={getSeverityColor(blocked.severity)}
                            size="small"
                          />
                        </TableCell>
                        <TableCell>{blocked.reason}</TableCell>
                        <TableCell>
                          {new Date(blocked.timestamp).toLocaleString()}
                        </TableCell>
                        <TableCell>
                          {blocked.expiry ? new Date(blocked.expiry).toLocaleString() : 'Permanent'}
                        </TableCell>
                        <TableCell>
                          <Tooltip title="Check Reputation">
                            <IconButton
                              size="small"
                              onClick={() => handleCheckReputation(blocked.ip)}
                            >
                              <SecurityIcon />
                            </IconButton>
                          </Tooltip>
                          <Tooltip title="Unblock">
                            <IconButton
                              size="small"
                              color="success"
                              onClick={() => handleUnblockIP(blocked.ip)}
                            >
                              <CheckCircleIcon />
                            </IconButton>
                          </Tooltip>
                          <Tooltip title="Isolate">
                            <IconButton
                              size="small"
                              color="warning"
                              onClick={() => handleIsolateIP(blocked.ip)}
                            >
                              <BlockIcon />
                            </IconButton>
                          </Tooltip>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TableContainer>
          </CardContent>
        )}

        {/* Tab 1: Block History */}
        {tabValue === 1 && (
          <CardContent>
            <TableContainer component={Paper}>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>Timestamp</TableCell>
                    <TableCell>IP Address</TableCell>
                    <TableCell>Action</TableCell>
                    <TableCell>Severity</TableCell>
                    <TableCell>Reason</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {blockHistory.map((entry, idx) => (
                    <TableRow key={idx}>
                      <TableCell>{new Date(entry.timestamp).toLocaleString()}</TableCell>
                      <TableCell>{entry.ip}</TableCell>
                      <TableCell><Chip label={entry.action} size="small" /></TableCell>
                      <TableCell>
                        <Chip
                          label={entry.severity}
                          color={getSeverityColor(entry.severity)}
                          size="small"
                        />
                      </TableCell>
                      <TableCell>{entry.reason}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          </CardContent>
        )}

        {/* Tab 2: Attack Types */}
        {tabValue === 2 && (
          <CardContent>
            <Typography variant="h6" gutterBottom>
              Detectable Attack Types ({attackTypes.total_types || 0})
            </Typography>
            <Grid container spacing={2}>
              {Object.entries(attackTypes.categories || {}).map(([category, types]) => (
                <Grid item xs={12} md={6} key={category}>
                  <Paper sx={{ p: 2 }}>
                    <Typography variant="subtitle1" fontWeight="bold" gutterBottom>
                      {category}
                    </Typography>
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                      {types.map((type) => (
                        <Chip key={type} label={type} size="small" variant="outlined" />
                      ))}
                    </Box>
                  </Paper>
                </Grid>
              ))}
            </Grid>
          </CardContent>
        )}

        {/* Tab 3: Maintenance */}
        {tabValue === 3 && (
          <CardContent>
            <Grid container spacing={2}>
              <Grid item xs={12} md={6}>
                <Card variant="outlined">
                  <CardContent>
                    <Typography variant="h6" gutterBottom>Clean Up Expired Blocks</Typography>
                    <Typography variant="body2" color="textSecondary" paragraph>
                      Remove expired temporary blocks from the system
                    </Typography>
                    <Button
                      variant="contained"
                      startIcon={<RefreshIcon />}
                      onClick={handleCleanup}
                    >
                      Clean Up
                    </Button>
                  </CardContent>
                </Card>
              </Grid>
              
              <Grid item xs={12} md={6}>
                <Card variant="outlined">
                  <CardContent>
                    <Typography variant="h6" gutterBottom color="error">
                      Clear All Blocks (Emergency)
                    </Typography>
                    <Typography variant="body2" color="textSecondary" paragraph>
                      Remove ALL blocks immediately. Use only in emergency situations.
                    </Typography>
                    <Button
                      variant="contained"
                      color="error"
                      startIcon={<DeleteIcon />}
                      onClick={handleClearAll}
                    >
                      Clear All Blocks
                    </Button>
                  </CardContent>
                </Card>
              </Grid>
            </Grid>
          </CardContent>
        )}
      </Card>

      {/* Block IP Dialog */}
      <Dialog open={blockDialogOpen} onClose={() => setBlockDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Block IP Address</DialogTitle>
        <DialogContent>
          <Box sx={{ pt: 2, display: 'flex', flexDirection: 'column', gap: 2 }}>
            <TextField
              label="IP Address"
              value={blockForm.ip}
              onChange={(e) => setBlockForm({ ...blockForm, ip: e.target.value })}
              placeholder="192.168.1.100"
              fullWidth
            />
            
            <FormControl fullWidth>
              <InputLabel>Action</InputLabel>
              <Select
                value={blockForm.action}
                onChange={(e) => setBlockForm({ ...blockForm, action: e.target.value })}
                label="Action"
              >
                <MenuItem value="BLOCK_INCOMING">Block Incoming</MenuItem>
                <MenuItem value="BLOCK_OUTGOING">Block Outgoing</MenuItem>
                <MenuItem value="BLOCK_BIDIRECTIONAL">Block Both Directions</MenuItem>
                <MenuItem value="ISOLATE">Isolate/Quarantine</MenuItem>
                <MenuItem value="RATE_LIMIT">Rate Limit</MenuItem>
              </Select>
            </FormControl>
            
            <FormControl fullWidth>
              <InputLabel>Duration</InputLabel>
              <Select
                value={blockForm.duration}
                onChange={(e) => setBlockForm({ ...blockForm, duration: e.target.value })}
                label="Duration"
              >
                <MenuItem value="TEMPORARY_5MIN">5 Minutes</MenuItem>
                <MenuItem value="TEMPORARY_1HOUR">1 Hour</MenuItem>
                <MenuItem value="TEMPORARY_24HOUR">24 Hours</MenuItem>
                <MenuItem value="TEMPORARY_7DAYS">7 Days</MenuItem>
                <MenuItem value="PERMANENT">Permanent</MenuItem>
              </Select>
            </FormControl>
            
            <FormControl fullWidth>
              <InputLabel>Severity</InputLabel>
              <Select
                value={blockForm.severity}
                onChange={(e) => setBlockForm({ ...blockForm, severity: e.target.value })}
                label="Severity"
              >
                <MenuItem value="low">Low</MenuItem>
                <MenuItem value="medium">Medium</MenuItem>
                <MenuItem value="high">High</MenuItem>
                <MenuItem value="critical">Critical</MenuItem>
              </Select>
            </FormControl>
            
            <TextField
              label="Reason"
              value={blockForm.reason}
              onChange={(e) => setBlockForm({ ...blockForm, reason: e.target.value })}
              multiline
              rows={3}
              placeholder="Reason for blocking this IP..."
              fullWidth
            />
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setBlockDialogOpen(false)}>Cancel</Button>
          <Button
            variant="contained"
            onClick={handleBlockIP}
            disabled={!blockForm.ip}
          >
            Block IP
          </Button>
        </DialogActions>
      </Dialog>

      {/* IP Reputation Dialog */}
      <Dialog open={reputationDialogOpen} onClose={() => setReputationDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>IP Reputation: {selectedIP}</DialogTitle>
        <DialogContent>
          {ipReputation && (
            <Box sx={{ pt: 2 }}>
              <Grid container spacing={2}>
                <Grid item xs={6}>
                  <Typography variant="body2" color="textSecondary">Attack Score</Typography>
                  <Typography variant="h5">{ipReputation.attack_score.toFixed(2)}</Typography>
                </Grid>
                <Grid item xs={6}>
                  <Typography variant="body2" color="textSecondary">Anomaly Count</Typography>
                  <Typography variant="h5">{ipReputation.anomaly_count}</Typography>
                </Grid>
                <Grid item xs={12}>
                  <Typography variant="body2" color="textSecondary">Should Block</Typography>
                  <Chip
                    label={ipReputation.should_block ? 'YES' : 'NO'}
                    color={ipReputation.should_block ? 'error' : 'success'}
                  />
                </Grid>
                <Grid item xs={12}>
                  <Typography variant="body2" color="textSecondary" gutterBottom>
                    Attack Types Detected
                  </Typography>
                  <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                    {ipReputation.attack_types.map((type, idx) => (
                      <Chip key={idx} label={type} size="small" color="warning" />
                    ))}
                  </Box>
                </Grid>
              </Grid>
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setReputationDialogOpen(false)}>Close</Button>
          {ipReputation?.should_block && (
            <Button
              variant="contained"
              color="error"
              startIcon={<BlockIcon />}
              onClick={() => {
                setBlockForm({ ...blockForm, ip: selectedIP });
                setReputationDialogOpen(false);
                setBlockDialogOpen(true);
              }}
            >
              Block This IP
            </Button>
          )}
        </DialogActions>
      </Dialog>
    </Box>
  );
}
