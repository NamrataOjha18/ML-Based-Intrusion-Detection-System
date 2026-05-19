import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Box,
  Card,
  CardContent,
  Typography,
  Grid,
  Chip,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Paper,
  LinearProgress,
  IconButton,
  Switch,
  FormControlLabel,
  Tooltip,
  Select,
  MenuItem,
  FormControl,
  InputLabel,
  Button,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  List,
  ListItem,
  ListItemText,
  ListItemSecondaryAction,
  Divider,
  Alert,
  Snackbar,
} from '@mui/material';
import {
  PlayArrow as PlayIcon,
  Pause as PauseIcon,
  Stop as StopIcon,
  Clear as ClearIcon,
  FilterList as FilterIcon,
  NetworkCheck as NetworkIcon,
  Speed as SpeedIcon,
  Security as SecurityIcon,
  Save as SaveIcon,
  FolderOpen as FolderIcon,
  Download as DownloadIcon,
  Delete as DeleteIcon,
  History as HistoryIcon,
} from '@mui/icons-material';
import { trafficAPI } from '../services/api';

const LiveTrafficMonitor = () => {
  const [traffic, setTraffic] = useState([]);
  const [isMonitoring, setIsMonitoring] = useState(false);
  const [interfaces, setInterfaces] = useState([]);
  const [interfaceMap, setInterfaceMap] = useState({});
  const [selectedInterface, setSelectedInterface] = useState('ALL');
  const [captureActive, setCaptureActive] = useState(false);
  const [mlEnabled, setMlEnabled] = useState(true);
  const [stats, setStats] = useState({
    total: 0,
    normal: 0,
    suspicious: 0,
    malicious: 0,
    bytesPerSecond: 0,
    packetsPerSecond: 0,
  });
  const [filters, setFilters] = useState({
    showNormal: true,
    showSuspicious: true,
    showMalicious: true,
  });
  
  // Session management
  const [currentSessionId, setCurrentSessionId] = useState(null);
  const [currentSessionName, setCurrentSessionName] = useState('');
  const [sessions, setSessions] = useState([]);
  const [showSessionDialog, setShowSessionDialog] = useState(false);
  const [showLoadDialog, setShowLoadDialog] = useState(false);
  const [newSessionName, setNewSessionName] = useState('');
  const [newSessionDesc, setNewSessionDesc] = useState('');
  
  // Notification
  const [snackbar, setSnackbar] = useState({ open: false, message: '', severity: 'info' });
  
  const maxTrafficItems = 1000;
  const canvasRef = useRef(null);
  const lastFetchTime = useRef(Date.now());
  const animationFrameRef = useRef(null);

  // Get color based on threat level
  const getTrafficColor = (threatLevel) => {
    switch (threatLevel) {
      case 'critical':
        return { bg: '#dc2626', text: '#ffffff', label: 'CRITICAL', glow: 'rgba(220, 38, 38, 0.5)' };
      case 'high':
        return { bg: '#ea580c', text: '#ffffff', label: 'HIGH THREAT', glow: 'rgba(234, 88, 12, 0.5)' };
      case 'medium':
        return { bg: '#f59e0b', text: '#000000', label: 'SUSPICIOUS', glow: 'rgba(245, 158, 11, 0.5)' };
      case 'low':
        return { bg: '#3b82f6', text: '#ffffff', label: 'LOW RISK', glow: 'rgba(59, 130, 246, 0.5)' };
      default:
        return { bg: '#10b981', text: '#000000', label: 'NORMAL', glow: 'rgba(16, 185, 129, 0.5)' };
    }
  };

  const getProtocolColor = (protocol) => {
    const colors = {
      'TCP': '#3b82f6',
      'UDP': '#8b5cf6',
      'ICMP': '#ec4899',
      'HTTP': '#10b981',
      'HTTPS': '#059669',
      'DNS': '#f59e0b',
      'SSH': '#6366f1',
      'FTP': '#ef4444',
    };
    return colors[protocol] || '#6b7280';
  };

  // Save current state to localStorage for persistence across navigation
  useEffect(() => {
    if (currentSessionId) {
      localStorage.setItem('currentSessionId', currentSessionId);
      localStorage.setItem('currentSessionName', currentSessionName);
    }
  }, [currentSessionId, currentSessionName]);

  // Auto-resume session on component mount
  useEffect(() => {
    const savedSessionId = localStorage.getItem('currentSessionId');
    const savedSessionName = localStorage.getItem('currentSessionName');
    
    if (savedSessionId) {
      setCurrentSessionId(savedSessionId);
      setCurrentSessionName(savedSessionName || 'Resumed Session');
      
      // Check if capture was active and load session data
      trafficAPI.getCaptureStatus().then(async (response) => {
        const isActive = response.data.capture_active && response.data.session_id === savedSessionId;
        
        // Always load existing session data first
        await loadSessionData(savedSessionId);
        
        // Then enable monitoring if capture is active
        if (isActive) {
          setCaptureActive(true);
          setIsMonitoring(true);
          showNotification('Resumed active capture session', 'success');
        } else {
          showNotification(`Loaded session: ${savedSessionName}`, 'info');
        }
      }).catch(err => {
        console.error('Error checking capture status:', err);
      });
    }
  }, []);

  const loadSessionData = async (sessionId) => {
    try {
      const response = await trafficAPI.getSessionPackets(sessionId, 0, 1000);
      if (response.data && response.data.length > 0) {
        // Sort by timestamp descending (newest first) to match live stream order
        const sortedData = [...response.data].sort((a, b) => 
          new Date(b.timestamp) - new Date(a.timestamp)
        );
        setTraffic(sortedData);
        
        // Update stats from loaded data
        const loadedStats = response.data.reduce((acc, item) => {
          acc.total++;
          acc.bytesPerSecond += item.packetSize || 0;
          if (item.threatLevel === 'critical' || item.threatLevel === 'high') {
            acc.malicious++;
          } else if (item.threatLevel === 'medium') {
            acc.suspicious++;
          } else {
            acc.normal++;
          }
          return acc;
        }, { total: 0, normal: 0, suspicious: 0, malicious: 0, bytesPerSecond: 0, packetsPerSecond: 0 });
        
        setStats(loadedStats);
        console.log(`Loaded ${response.data.length} packets from session ${sessionId}`);
      }
    } catch (error) {
      console.error('Error loading session data:', error);
      showNotification('Failed to load session data', 'error');
    }
  };

  const showNotification = (message, severity = 'info') => {
    setSnackbar({ open: true, message, severity });
  };

  // Draw network visualization
  const drawNetworkVisualization = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    
    const width = canvas.width;
    const height = canvas.height;

    ctx.fillStyle = '#0f172a';
    ctx.fillRect(0, 0, width, height);

    // Grid
    ctx.strokeStyle = '#1e293b';
    ctx.lineWidth = 0.5;
    for (let i = 0; i < width; i += 50) {
      ctx.beginPath();
      ctx.moveTo(i, 0);
      ctx.lineTo(i, height);
      ctx.stroke();
    }
    for (let i = 0; i < height; i += 50) {
      ctx.beginPath();
      ctx.moveTo(0, i);
      ctx.lineTo(width, i);
      ctx.stroke();
    }

    if (traffic.length === 0) {
      ctx.fillStyle = '#94a3b8';
      ctx.font = '16px sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText(
        currentSessionId ? 'Session loaded. Click "Start Capture" to continue.' : 'No traffic. Click "New Session" to start.',
        width / 2,
        height / 2
      );
      ctx.textAlign = 'left';
      
      ctx.fillStyle = 'rgba(255, 255, 255, 0.1)';
      ctx.fillRect(10, 10, 200, 120);
      ctx.fillStyle = '#ffffff';
      ctx.font = '12px monospace';
      ctx.fillText(`Session: ${currentSessionName || 'None'}`, 20, 30);
      ctx.fillText(`Traffic: 0 pkt/s`, 20, 50);
      ctx.fillText(`Bandwidth: 0.0 KB/s`, 20, 70);
      ctx.fillText(`Normal: 0`, 20, 90);
      ctx.fillText(`Threats: 0`, 20, 110);
      return;
    }

    // Draw flowing traffic
    const recentTraffic = traffic.slice(0, 20);
    recentTraffic.forEach((item, index) => {
      const y = (index * height) / 20;
      const color = getTrafficColor(item.threatLevel);
      const progress = (Date.now() - new Date(item.timestamp).getTime()) / 3000;

      if (progress < 1) {
        const x = width * (1 - progress);
        
        ctx.shadowBlur = 20;
        ctx.shadowColor = color.glow;
        
        ctx.strokeStyle = color.bg;
        ctx.lineWidth = 3;
        ctx.beginPath();
        ctx.moveTo(x, y);
        ctx.lineTo(x + 100, y);
        ctx.stroke();

        ctx.fillStyle = color.bg;
        ctx.beginPath();
        ctx.arc(x, y, 5, 0, Math.PI * 2);
        ctx.fill();

        ctx.shadowBlur = 0;
      }
    });

    // Stats overlay
    ctx.fillStyle = 'rgba(255, 255, 255, 0.1)';
    ctx.fillRect(10, 10, 220, 140);
    ctx.fillStyle = '#ffffff';
    ctx.font = '12px monospace';
    ctx.fillText(`Session: ${currentSessionName ? currentSessionName.substring(0, 15) : 'None'}`, 20, 30);
    ctx.fillText(`Traffic: ${stats.packetsPerSecond} pkt/s`, 20, 55);
    ctx.fillText(`Bandwidth: ${(stats.bytesPerSecond / 1024).toFixed(1)} KB/s`, 20, 75);
    ctx.fillText(`Normal: ${stats.normal}`, 20, 95);
    ctx.fillText(`Threats: ${stats.suspicious + stats.malicious}`, 20, 115);
    ctx.fillText(`Total: ${stats.total}`, 20, 135);
  }, [traffic, stats, currentSessionName]);

  // Fetch interfaces and status on load
  useEffect(() => {
    const fetchInterfaces = async () => {
      try {
        const response = await trafficAPI.getInterfaces();
        if (response.data && response.data.interfaces) {
          const map = { 'ALL': 'All Interfaces' };
          const ifaceList = ['ALL'];
          
          response.data.interfaces.forEach(iface => {
            map[iface.guid] = iface.description;
            ifaceList.push(iface.guid);
          });
          
          setInterfaceMap(map);
          setInterfaces(ifaceList);
          setCaptureActive(response.data.captureActive || false);
        }
        
        const mlStatus = await trafficAPI.getMLStatus();
        if (mlStatus.data) {
          setMlEnabled(mlStatus.data.ml_enabled || false);
        }
      } catch (error) {
        console.error('Error fetching interfaces:', error);
        setInterfaces(['ALL']);
        setInterfaceMap({ 'ALL': 'All Interfaces' });
      }
    };
    fetchInterfaces();
  }, []);

  // Fetch live traffic with session support
  useEffect(() => {
    if (!isMonitoring) return;

    let isActive = true;

    const fetchTraffic = async () => {
      if (!isActive) return;
      
      try {
        const now = Date.now();
        if (now - lastFetchTime.current < 500) {
          setTimeout(fetchTraffic, 1000);
          return;
        }
        lastFetchTime.current = now;

        const response = await trafficAPI.getLiveStream(100, currentSessionId);
        
        if (response.data && response.data.length > 0) {
          setTraffic((prev) => {
            const updated = [...response.data, ...prev].slice(0, maxTrafficItems);
            return updated;
          });

          const newStats = response.data.reduce((acc, item) => {
            acc.total++;
            acc.bytesPerSecond += item.packetSize || 0;
            if (item.threatLevel === 'critical' || item.threatLevel === 'high') {
              acc.malicious++;
            } else if (item.threatLevel === 'medium') {
              acc.suspicious++;
            } else {
              acc.normal++;
            }
            return acc;
          }, { total: 0, normal: 0, suspicious: 0, malicious: 0, bytesPerSecond: 0 });

          newStats.packetsPerSecond = response.data.length;

          setStats((prev) => ({
            total: prev.total + newStats.total,
            normal: prev.normal + newStats.normal,
            suspicious: prev.suspicious + newStats.suspicious,
            malicious: prev.malicious + newStats.malicious,
            bytesPerSecond: newStats.bytesPerSecond,
            packetsPerSecond: newStats.packetsPerSecond,
          }));
        }
      } catch (error) {
        console.error('Error fetching traffic:', error);
      }

      if (isActive) {
        setTimeout(fetchTraffic, 1000);
      }
    };

    fetchTraffic();

    return () => {
      isActive = false;
    };
  }, [isMonitoring, currentSessionId]);

  // Animate canvas
  useEffect(() => {
    if (!canvasRef.current) return;
    
    let lastRender = Date.now();
    
    const animate = () => {
      const now = Date.now();
      if (now - lastRender >= 33) {
        if (canvasRef.current) {
          drawNetworkVisualization();
        }
        lastRender = now;
      }
      animationFrameRef.current = requestAnimationFrame(animate);
    };

    animate();

    return () => {
      if (animationFrameRef.current) {
        cancelAnimationFrame(animationFrameRef.current);
      }
    };
  }, [drawNetworkVisualization]);

  const filteredTraffic = React.useMemo(() => {
    return traffic.filter((item) => {
      if (item.threatLevel === 'critical' || item.threatLevel === 'high') {
        return filters.showMalicious;
      } else if (item.threatLevel === 'medium') {
        return filters.showSuspicious;
      } else {
        return filters.showNormal;
      }
    });
  }, [traffic, filters]);

  const formatBytes = (bytes) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  const formatTimestamp = (timestamp) => {
    const date = new Date(timestamp);
    return date.toLocaleTimeString('en-US', { 
      hour12: false, 
      hour: '2-digit', 
      minute: '2-digit', 
      second: '2-digit', 
      fractionalSecondDigits: 3 
    });
  };

  // Session management handlers
  const handleCreateSession = async () => {
    try {
      if (!newSessionName) {
        showNotification('Please enter a session name', 'warning');
        return;
      }
      
      const response = await trafficAPI.createSession({
        name: newSessionName,
        description: newSessionDesc,
        interface: selectedInterface === 'ALL' ? null : selectedInterface,
        ml_enabled: mlEnabled
      });
      
      if (response.data) {
        setCurrentSessionId(response.data.id);
        setCurrentSessionName(response.data.name);
        setShowSessionDialog(false);
        setNewSessionName('');
        setNewSessionDesc('');
        showNotification('Session created successfully', 'success');
        
        // Auto-start capture
        handleStartCapture(response.data.id);
      }
    } catch (error) {
      console.error('Error creating session:', error);
      showNotification('Failed to create session', 'error');
    }
  };

  const handleLoadSessions = async () => {
    try {
      const response = await trafficAPI.listSessions();
      if (response.data) {
        setSessions(response.data);
        setShowLoadDialog(true);
      }
    } catch (error) {
      console.error('Error loading sessions:', error);
      showNotification('Failed to load sessions', 'error');
    }
  };

  const handleSelectSession = async (session) => {
    setCurrentSessionId(session.id);
    setCurrentSessionName(session.name);
    setShowLoadDialog(false);
    
    // Load session data
    await loadSessionData(session.id);
    
    // Resume if active
    if (session.is_active) {
      handleStartCapture(session.id);
    }
  };

  const handleDeleteSession = async (sessionId) => {
    try {
      await trafficAPI.deleteSession(sessionId);
      setSessions(sessions.filter(s => s.id !== sessionId));
      showNotification('Session deleted', 'success');
      
      if (currentSessionId === sessionId) {
        setCurrentSessionId(null);
        setCurrentSessionName('');
        setTraffic([]);
        localStorage.removeItem('currentSessionId');
        localStorage.removeItem('currentSessionName');
      }
    } catch (error) {
      console.error('Error deleting session:', error);
      showNotification('Failed to delete session', 'error');
    }
  };

  const handleStartCapture = async (sessionId = null) => {
    try {
      const iface = selectedInterface === 'ALL' ? null : selectedInterface;
      const response = await trafficAPI.startCapture(iface, sessionId || currentSessionId, null);
      
      if (response.data) {
        setCaptureActive(true);
        setIsMonitoring(true);  // Enable monitoring to fetch live traffic
        if (!currentSessionId && response.data.session_id) {
          setCurrentSessionId(response.data.session_id);
          setCurrentSessionName(response.data.session_name);
        }
        
        const ifaceName = interfaceMap[selectedInterface] || selectedInterface;
        showNotification(`Capture started on: ${ifaceName}`, 'success');
      }
    } catch (error) {
      console.error('Error starting capture:', error);
      const errorMsg = error.response?.data?.detail || error.response?.data?.message || error.message || 'Unknown error';
      showNotification(`Error starting capture: ${errorMsg}`, 'error');
    }
  };

  const handleStopCapture = async () => {
    try {
      const response = await trafficAPI.stopCapture();
      setCaptureActive(false);
      setIsMonitoring(false);  // Stop monitoring when capture stops
      showNotification(`Capture stopped. ${response.data.packets_captured} packets captured`, 'info');
    } catch (error) {
      console.error('Error stopping capture:', error);
      showNotification('Error stopping capture', 'error');
    }
  };

  const handleToggleML = async () => {
    try {
      const response = await trafficAPI.toggleML(!mlEnabled);
      setMlEnabled(!mlEnabled);
      showNotification(response.data.status, 'info');
    } catch (error) {
      console.error('Error toggling ML:', error);
    }
  };

  const handleExportCSV = async () => {
    if (!currentSessionId) {
      showNotification('No active session to export', 'warning');
      return;
    }
    
    try {
      const response = await trafficAPI.exportSessionCSV(currentSessionId);
      const url = window.URL.createObjectURL(new Blob([response.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `capture_${currentSessionName}.csv`);
      document.body.appendChild(link);
      link.click();
      link.remove();
      showNotification('Export successful', 'success');
    } catch (error) {
      console.error('Error exporting CSV:', error);
      showNotification('Export failed', 'error');
    }
  };

  const handleExportJSON = async () => {
    if (!currentSessionId) {
      showNotification('No active session to export', 'warning');
      return;
    }
    
    try {
      const response = await trafficAPI.exportSessionJSON(currentSessionId);
      const url = window.URL.createObjectURL(new Blob([response.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `capture_${currentSessionName}.json`);
      document.body.appendChild(link);
      link.click();
      link.remove();
      showNotification('Export successful', 'success');
    } catch (error) {
      console.error('Error exporting JSON:', error);
      showNotification('Export failed', 'error');
    }
  };

  return (
    <Box sx={{ p: 3 }}>
      {/* Header */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
          <NetworkIcon sx={{ fontSize: 40, color: '#3b82f6' }} />
          <Box>
            <Typography variant="h4" sx={{ fontWeight: 600, color: '#fff' }}>
              Advanced Traffic Monitor
            </Typography>
            <Typography variant="body2" sx={{ color: '#94a3b8' }}>
              Session: {currentSessionName || 'No active session'} | Packets: {stats.total}
            </Typography>
          </Box>
        </Box>
        <Box sx={{ display: 'flex', gap: 2, alignItems: 'center', flexWrap: 'wrap' }}>
          <FormControl sx={{ minWidth: 200 }}>
            <InputLabel sx={{ color: '#94a3b8' }}>Network Interface</InputLabel>
            <Select
              value={selectedInterface}
              onChange={(e) => setSelectedInterface(e.target.value)}
              sx={{ 
                bgcolor: '#1e293b', 
                color: '#fff',
                '.MuiOutlinedInput-notchedOutline': { borderColor: '#334155' },
                '&:hover .MuiOutlinedInput-notchedOutline': { borderColor: '#3b82f6' },
              }}
              label="Network Interface"
            >
              {interfaces.map((iface) => (
                <MenuItem key={iface} value={iface}>
                  {interfaceMap[iface] || iface}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
          
          <FormControlLabel
            control={
              <Switch
                checked={mlEnabled}
                onChange={handleToggleML}
                color="primary"
              />
            }
            label={
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                <SecurityIcon sx={{ fontSize: 20 }} />
                <Typography variant="body2" sx={{ color: '#fff' }}>
                  {mlEnabled ? 'ML Detection' : 'Heuristic Only'}
                </Typography>
              </Box>
            }
          />
          
          <Tooltip title="New Session">
            <Button
              onClick={() => setShowSessionDialog(true)}
              variant="contained"
              startIcon={<SaveIcon />}
              sx={{ bgcolor: '#8b5cf6', '&:hover': { bgcolor: '#7c3aed' } }}
            >
              New Session
            </Button>
          </Tooltip>
          
          <Tooltip title="Load Session">
            <IconButton
              onClick={handleLoadSessions}
              sx={{ bgcolor: '#334155', color: '#fff', '&:hover': { bgcolor: '#475569' } }}
            >
              <FolderIcon />
            </IconButton>
          </Tooltip>
          
          <Tooltip title="Export CSV">
            <IconButton
              onClick={handleExportCSV}
              disabled={!currentSessionId}
              sx={{ bgcolor: '#334155', color: '#fff', '&:hover': { bgcolor: '#475569' } }}
            >
              <DownloadIcon />
            </IconButton>
          </Tooltip>
          
          <Button
            onClick={captureActive ? handleStopCapture : handleStartCapture}
            variant="contained"
            startIcon={captureActive ? <StopIcon /> : <PlayIcon />}
            sx={{
              bgcolor: captureActive ? '#dc2626' : '#10b981',
              '&:hover': { bgcolor: captureActive ? '#b91c1c' : '#059669' },
            }}
          >
            {captureActive ? 'Stop' : 'Start'} Capture
          </Button>
          
          <IconButton
            onClick={() => setIsMonitoring(!isMonitoring)}
            sx={{
              bgcolor: isMonitoring ? '#dc2626' : '#10b981',
              color: '#fff',
              '&:hover': { bgcolor: isMonitoring ? '#b91c1c' : '#059669' },
            }}
          >
            {isMonitoring ? <PauseIcon /> : <PlayIcon />}
          </IconButton>
          
          <IconButton
            onClick={() => {
              setTraffic([]);
              setStats({ total: 0, normal: 0, suspicious: 0, malicious: 0, bytesPerSecond: 0, packetsPerSecond: 0 });
            }}
            sx={{ bgcolor: '#334155', color: '#fff', '&:hover': { bgcolor: '#475569' } }}
          >
            <ClearIcon />
          </IconButton>
        </Box>
      </Box>

      {/* Stats Cards */}
      <Grid container spacing={3} sx={{ mb: 3 }}>
        <Grid item xs={12} md={3}>
          <Card sx={{ bgcolor: '#1e293b', border: '1px solid #334155' }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <Box>
                  <Typography variant="body2" sx={{ color: '#94a3b8', mb: 1 }}>
                    Total Packets
                  </Typography>
                  <Typography variant="h4" sx={{ color: '#fff', fontWeight: 600 }}>
                    {stats.total.toLocaleString()}
                  </Typography>
                </Box>
                <SpeedIcon sx={{ fontSize: 40, color: '#3b82f6', opacity: 0.5 }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={3}>
          <Card sx={{ bgcolor: '#1e293b', border: '1px solid #10b981' }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <Box>
                  <Typography variant="body2" sx={{ color: '#94a3b8', mb: 1 }}>
                    Normal Traffic
                  </Typography>
                  <Typography variant="h4" sx={{ color: '#10b981', fontWeight: 600 }}>
                    {stats.normal}
                  </Typography>
                </Box>
                <Box sx={{ width: 40, height: 40, borderRadius: '50%', bgcolor: '#10b981', opacity: 0.2 }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={3}>
          <Card sx={{ bgcolor: '#1e293b', border: '1px solid #f59e0b' }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <Box>
                  <Typography variant="body2" sx={{ color: '#94a3b8', mb: 1 }}>
                    Suspicious
                  </Typography>
                  <Typography variant="h4" sx={{ color: '#f59e0b', fontWeight: 600 }}>
                    {stats.suspicious}
                  </Typography>
                </Box>
                <Box sx={{ width: 40, height: 40, borderRadius: '50%', bgcolor: '#f59e0b', opacity: 0.2 }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={3}>
          <Card sx={{ bgcolor: '#1e293b', border: '1px solid #dc2626' }}>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <Box>
                  <Typography variant="body2" sx={{ color: '#94a3b8', mb: 1 }}>
                    Malicious
                  </Typography>
                  <Typography variant="h4" sx={{ color: '#dc2626', fontWeight: 600 }}>
                    {stats.malicious}
                  </Typography>
                </Box>
                <SecurityIcon sx={{ fontSize: 40, color: '#dc2626', opacity: 0.5 }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Network Visualization Canvas */}
      <Card sx={{ bgcolor: '#1e293b', border: '1px solid #334155', mb: 3 }}>
        <CardContent>
          <Typography variant="h6" sx={{ color: '#fff', mb: 2 }}>
            Traffic Flow Visualization
          </Typography>
          <Box sx={{ position: 'relative', width: '100%', height: 300, borderRadius: 1, overflow: 'hidden' }}>
            <canvas
              ref={canvasRef}
              width={1200}
              height={300}
              style={{ width: '100%', height: '100%', display: 'block' }}
            />
          </Box>
          <Box sx={{ display: 'flex', gap: 2, mt: 2, flexWrap: 'wrap' }}>
            <Chip label="🔴 Critical" size="small" sx={{ bgcolor: '#dc2626', color: '#fff' }} />
            <Chip label="🟠 High Threat" size="small" sx={{ bgcolor: '#ea580c', color: '#fff' }} />
            <Chip label="🟡 Suspicious" size="small" sx={{ bgcolor: '#f59e0b', color: '#000' }} />
            <Chip label="🔵 Low Risk" size="small" sx={{ bgcolor: '#3b82f6', color: '#fff' }} />
            <Chip label="🟢 Normal" size="small" sx={{ bgcolor: '#10b981', color: '#000' }} />
          </Box>
        </CardContent>
      </Card>

      {/* Filters */}
      <Card sx={{ bgcolor: '#1e293b', border: '1px solid #334155', mb: 3 }}>
        <CardContent>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 3 }}>
            <FilterIcon sx={{ color: '#94a3b8' }} />
            <FormControlLabel
              control={
                <Switch
                  checked={filters.showNormal}
                  onChange={(e) => setFilters({ ...filters, showNormal: e.target.checked })}
                  sx={{ '& .MuiSwitch-switchBase.Mui-checked': { color: '#10b981' } }}
                />
              }
              label={<Typography sx={{ color: '#94a3b8' }}>Normal Traffic</Typography>}
            />
            <FormControlLabel
              control={
                <Switch
                  checked={filters.showSuspicious}
                  onChange={(e) => setFilters({ ...filters, showSuspicious: e.target.checked })}
                  sx={{ '& .MuiSwitch-switchBase.Mui-checked': { color: '#f59e0b' } }}
                />
              }
              label={<Typography sx={{ color: '#94a3b8' }}>Suspicious</Typography>}
            />
            <FormControlLabel
              control={
                <Switch
                  checked={filters.showMalicious}
                  onChange={(e) => setFilters({ ...filters, showMalicious: e.target.checked })}
                  sx={{ '& .MuiSwitch-switchBase.Mui-checked': { color: '#dc2626' } }}
                />
              }
              label={<Typography sx={{ color: '#94a3b8' }}>Malicious</Typography>}
            />
          </Box>
        </CardContent>
      </Card>

      {/* Live Traffic Table */}
      <Card sx={{ bgcolor: '#1e293b', border: '1px solid #334155' }}>
        <CardContent>
          <Typography variant="h6" sx={{ color: '#fff', mb: 2 }}>
            Live Traffic Stream ({filteredTraffic.length} packets)
          </Typography>
          {isMonitoring && (
            <LinearProgress
              sx={{
                mb: 2,
                bgcolor: '#334155',
                '& .MuiLinearProgress-bar': { bgcolor: '#3b82f6' },
              }}
            />
          )}
          <TableContainer component={Paper} sx={{ bgcolor: '#0f172a', maxHeight: 600 }}>
            <Table stickyHeader size="small">
              <TableHead>
                <TableRow>
                  <TableCell sx={{ bgcolor: '#1e293b', color: '#94a3b8', fontWeight: 600 }}>Time</TableCell>
                  <TableCell sx={{ bgcolor: '#1e293b', color: '#94a3b8', fontWeight: 600 }}>Source</TableCell>
                  <TableCell sx={{ bgcolor: '#1e293b', color: '#94a3b8', fontWeight: 600 }}>Destination</TableCell>
                  <TableCell sx={{ bgcolor: '#1e293b', color: '#94a3b8', fontWeight: 600 }}>Protocol</TableCell>
                  <TableCell sx={{ bgcolor: '#1e293b', color: '#94a3b8', fontWeight: 600 }}>Size</TableCell>
                  <TableCell sx={{ bgcolor: '#1e293b', color: '#94a3b8', fontWeight: 600 }}>Threat Level</TableCell>
                  <TableCell sx={{ bgcolor: '#1e293b', color: '#94a3b8', fontWeight: 600 }}>Attack Type</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {filteredTraffic.map((item, index) => {
                  const color = getTrafficColor(item.threatLevel);
                  const protocolColor = getProtocolColor(item.protocol);
                  
                  return (
                    <TableRow
                      key={item.id || index}
                      sx={{
                        bgcolor: index % 2 === 0 ? '#0f172a' : '#1e293b',
                        '&:hover': { bgcolor: '#334155' },
                        animation: index < 5 ? 'fadeIn 0.5s ease-in' : 'none',
                        '@keyframes fadeIn': {
                          from: { opacity: 0, transform: 'translateX(-20px)' },
                          to: { opacity: 1, transform: 'translateX(0)' },
                        },
                      }}
                    >
                      <TableCell sx={{ color: '#94a3b8', fontFamily: 'monospace', fontSize: '0.75rem' }}>
                        {formatTimestamp(item.timestamp)}
                      </TableCell>
                      <TableCell sx={{ color: '#fff', fontFamily: 'monospace' }}>
                        {item.sourceIp}:{item.sourcePort}
                      </TableCell>
                      <TableCell sx={{ color: '#fff', fontFamily: 'monospace' }}>
                        {item.destIp}:{item.destPort}
                      </TableCell>
                      <TableCell>
                        <Chip
                          label={item.protocol}
                          size="small"
                          sx={{
                            bgcolor: protocolColor,
                            color: '#fff',
                            fontWeight: 600,
                            fontSize: '0.7rem',
                          }}
                        />
                      </TableCell>
                      <TableCell sx={{ color: '#94a3b8', fontFamily: 'monospace' }}>
                        {formatBytes(item.packetSize || 0)}
                      </TableCell>
                      <TableCell>
                        <Chip
                          label={color.label}
                          size="small"
                          sx={{
                            bgcolor: color.bg,
                            color: color.text,
                            fontWeight: 600,
                            fontSize: '0.7rem',
                            boxShadow: `0 0 10px ${color.glow}`,
                          }}
                        />
                      </TableCell>
                      <TableCell sx={{ color: '#fff' }}>
                        {item.attackType || 'Normal'}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </TableContainer>
        </CardContent>
      </Card>

      {/* New Session Dialog */}
      <Dialog open={showSessionDialog} onClose={() => setShowSessionDialog(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ bgcolor: '#1e293b', color: '#fff' }}>Create New Capture Session</DialogTitle>
        <DialogContent sx={{ bgcolor: '#1e293b', mt: 2 }}>
          <TextField
            autoFocus
            margin="dense"
            label="Session Name"
            type="text"
            fullWidth
            variant="outlined"
            value={newSessionName}
            onChange={(e) => setNewSessionName(e.target.value)}
            sx={{
              '& .MuiOutlinedInput-root': { color: '#fff', bgcolor: '#0f172a' },
              '& .MuiInputLabel-root': { color: '#94a3b8' },
            }}
          />
          <TextField
            margin="dense"
            label="Description (Optional)"
            type="text"
            fullWidth
            multiline
            rows={3}
            variant="outlined"
            value={newSessionDesc}
            onChange={(e) => setNewSessionDesc(e.target.value)}
            sx={{
              mt: 2,
              '& .MuiOutlinedInput-root': { color: '#fff', bgcolor: '#0f172a' },
              '& .MuiInputLabel-root': { color: '#94a3b8' },
            }}
          />
        </DialogContent>
        <DialogActions sx={{ bgcolor: '#1e293b', p: 2 }}>
          <Button onClick={() => setShowSessionDialog(false)} sx={{ color: '#94a3b8' }}>
            Cancel
          </Button>
          <Button onClick={handleCreateSession} variant="contained" sx={{ bgcolor: '#3b82f6' }}>
            Create & Start
          </Button>
        </DialogActions>
      </Dialog>

      {/* Load Session Dialog */}
      <Dialog open={showLoadDialog} onClose={() => setShowLoadDialog(false)} maxWidth="md" fullWidth>
        <DialogTitle sx={{ bgcolor: '#1e293b', color: '#fff' }}>Load Capture Session</DialogTitle>
        <DialogContent sx={{ bgcolor: '#1e293b', mt: 2 }}>
          <List>
            {sessions.map((session) => (
              <React.Fragment key={session.id}>
                <ListItem
                  button
                  onClick={() => handleSelectSession(session)}
                  sx={{
                    bgcolor: '#0f172a',
                    mb: 1,
                    borderRadius: 1,
                    '&:hover': { bgcolor: '#334155' },
                  }}
                >
                  <HistoryIcon sx={{ color: '#3b82f6', mr: 2 }} />
                  <ListItemText
                    primary={
                      <Typography sx={{ color: '#fff', fontWeight: 600 }}>
                        {session.name} {session.is_active && <Chip label="ACTIVE" size="small" color="success" sx={{ ml: 1 }} />}
                      </Typography>
                    }
                    secondary={
                      <Typography variant="body2" sx={{ color: '#94a3b8' }}>
                        {new Date(session.started_at).toLocaleString()} | {session.total_packets.toLocaleString()} packets | {session.interface_name || 'All Interfaces'}
                      </Typography>
                    }
                  />
                  <ListItemSecondaryAction>
                    <IconButton
                      edge="end"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeleteSession(session.id);
                      }}
                      sx={{ color: '#dc2626' }}
                    >
                      <DeleteIcon />
                    </IconButton>
                  </ListItemSecondaryAction>
                </ListItem>
              </React.Fragment>
            ))}
            {sessions.length === 0 && (
              <Typography sx={{ color: '#94a3b8', textAlign: 'center', py: 4 }}>
                No saved sessions found
              </Typography>
            )}
          </List>
        </DialogContent>
        <DialogActions sx={{ bgcolor: '#1e293b', p: 2 }}>
          <Button onClick={() => setShowLoadDialog(false)} sx={{ color: '#94a3b8' }}>
            Close
          </Button>
        </DialogActions>
      </Dialog>

      {/* Snackbar for notifications */}
      <Snackbar
        open={snackbar.open}
        autoHideDuration={4000}
        onClose={() => setSnackbar({ ...snackbar, open: false })}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
      >
        <Alert
          onClose={() => setSnackbar({ ...snackbar, open: false })}
          severity={snackbar.severity}
          sx={{ width: '100%' }}
        >
          {snackbar.message}
        </Alert>
      </Snackbar>
    </Box>
  );
};

export default LiveTrafficMonitor;
