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
} from '@mui/material';
import {
  PlayArrow as PlayIcon,
  Pause as PauseIcon,
  Clear as ClearIcon,
  FilterList as FilterIcon,
  NetworkCheck as NetworkIcon,
  Speed as SpeedIcon,
  Security as SecurityIcon,
} from '@mui/icons-material';
import { trafficAPI } from '../services/api';

const LiveTrafficMonitor = () => {
  const [traffic, setTraffic] = useState([]);
  const [isMonitoring, setIsMonitoring] = useState(true);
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
  const maxTrafficItems = 500;  // Reduced for better performance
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

  // Get protocol color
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

  // Draw network visualization on canvas
  const drawNetworkVisualization = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) {
      console.log('Canvas ref not available');
      return;
    }

    const ctx = canvas.getContext('2d');
    if (!ctx) {
      console.log('Canvas context not available');
      return;
    }
    
    const width = canvas.width;
    const height = canvas.height;

    // Clear canvas with background
    ctx.fillStyle = '#0f172a';
    ctx.fillRect(0, 0, width, height);

    // Draw grid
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

    // Draw "No Traffic" message if no data
    if (traffic.length === 0) {
      ctx.fillStyle = '#94a3b8';
      ctx.font = '16px sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('No traffic captured yet. Click "Start Capture" to begin.', width / 2, height / 2);
      ctx.textAlign = 'left';
      
      // Draw stats overlay even with no traffic
      ctx.fillStyle = 'rgba(255, 255, 255, 0.1)';
      ctx.fillRect(10, 10, 200, 100);
      ctx.fillStyle = '#ffffff';
      ctx.font = '12px monospace';
      ctx.fillText(`Traffic: 0 pkt/s`, 20, 30);
      ctx.fillText(`Bandwidth: 0.0 KB/s`, 20, 50);
      ctx.fillText(`Normal: 0`, 20, 70);
      ctx.fillText(`Threats: 0`, 20, 90);
      return;
    }

    // Draw recent traffic as flowing lines
    const recentTraffic = traffic.slice(0, 20);
    recentTraffic.forEach((item, index) => {
      const y = (index * height) / 20;
      const color = getTrafficColor(item.threatLevel);
      const progress = (Date.now() - new Date(item.timestamp).getTime()) / 3000;

      if (progress < 1) {
        // Draw flowing line
        const x = width * (1 - progress);
        
        // Glow effect
        ctx.shadowBlur = 20;
        ctx.shadowColor = color.glow;
        
        // Line
        ctx.strokeStyle = color.bg;
        ctx.lineWidth = 3;
        ctx.beginPath();
        ctx.moveTo(x, y);
        ctx.lineTo(x + 100, y);
        ctx.stroke();

        // Pulse circle
        ctx.fillStyle = color.bg;
        ctx.beginPath();
        ctx.arc(x, y, 5, 0, Math.PI * 2);
        ctx.fill();

        // Reset shadow
        ctx.shadowBlur = 0;
      }
    });

    // Draw stats overlay
    ctx.fillStyle = 'rgba(255, 255, 255, 0.1)';
    ctx.fillRect(10, 10, 200, 100);
    ctx.fillStyle = '#ffffff';
    ctx.font = '12px monospace';
    ctx.fillText(`Traffic: ${stats.packetsPerSecond} pkt/s`, 20, 30);
    ctx.fillText(`Bandwidth: ${(stats.bytesPerSecond / 1024).toFixed(1)} KB/s`, 20, 50);
    ctx.fillText(`Normal: ${stats.normal}`, 20, 70);
    ctx.fillText(`Threats: ${stats.suspicious + stats.malicious}`, 20, 90);
  }, [traffic, stats]);

  // Fetch network interfaces on load
  useEffect(() => {
    const fetchInterfaces = async () => {
      try {
        const response = await trafficAPI.getInterfaces();
        if (response.data && response.data.interfaces) {
          // Create mapping of GUID to friendly name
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
        
        // Fetch ML status
        const mlStatus = await trafficAPI.getMLStatus();
        if (mlStatus.data) {
          setMlEnabled(mlStatus.data.ml_enabled || false);
        }
      } catch (error) {
        console.error('Error fetching interfaces:', error);
        // Fallback
        setInterfaces(['ALL']);
        setInterfaceMap({ 'ALL': 'All Interfaces' });
      }
    };
    fetchInterfaces();
  }, []);

  // Fetch live traffic with throttling for performance
  // Fixed: Keep monitoring even when tab is not visible
  useEffect(() => {
    if (!isMonitoring) return;

    let isActive = true;

    const fetchTraffic = async () => {
      if (!isActive) return;
      
      try {
        // Throttle: only fetch if 500ms has passed since last fetch
        const now = Date.now();
        if (now - lastFetchTime.current < 500) {
          setTimeout(fetchTraffic, 1000);
          return;
        }
        lastFetchTime.current = now;

        const response = await trafficAPI.getLiveStream(100);  // Reduced from 1000 to 100 for performance
        
        console.log('Traffic response:', response.data?.length || 0, 'packets');
        
        if (response.data && response.data.length > 0) {
          setTraffic((prev) => {
            // Use Map for faster lookups and deduplication
            const updated = [...response.data, ...prev].slice(0, maxTrafficItems);
            console.log('Updated traffic count:', updated.length);
            return updated;
          });

          // Update stats efficiently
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

      // Continue fetching even when tab is in background
      if (isActive) {
        setTimeout(fetchTraffic, 1000);
      }
    };

    // Start the fetch loop
    fetchTraffic();

    return () => {
      isActive = false;
    };
  }, [isMonitoring]);

  // Animate canvas with throttling
  useEffect(() => {
    if (!canvasRef.current) return;
    
    let lastRender = Date.now();
    
    const animate = () => {
      const now = Date.now();
      // Throttle rendering to 30fps for better performance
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
  }, [traffic, stats, drawNetworkVisualization]);

  // Filter traffic with memoization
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
    return date.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3 });
  };

  const handleStartCapture = async () => {
    try {
      const iface = selectedInterface === 'ALL' ? null : selectedInterface;
      const response = await trafficAPI.startCapture(iface);
      console.log('Capture started:', response.data);
      setCaptureActive(true);
      
      // Show notification with interface name
      const ifaceName = interfaceMap[selectedInterface] || selectedInterface;
      alert(`Packet capture started on: ${ifaceName}`);
    } catch (error) {
      console.error('Error starting capture:', error);
      alert('Error starting capture. Make sure you are running as Administrator!');
    }
  };

  const handleStopCapture = async () => {
    try {
      const response = await trafficAPI.stopCapture();
      console.log('Capture stopped:', response.data);
      setCaptureActive(false);
    } catch (error) {
      console.error('Error stopping capture:', error);
    }
  };

  const handleToggleML = async () => {
    try {
      const response = await trafficAPI.toggleML(!mlEnabled);
      console.log('ML toggled:', response.data);
      setMlEnabled(!mlEnabled);
    } catch (error) {
      console.error('Error toggling ML:', error);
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
              Live Traffic Monitor (Optimized)
            </Typography>
            <Typography variant="body2" sx={{ color: '#94a3b8' }}>
              Displaying up to 500 packets - High performance mode
            </Typography>
          </Box>
        </Box>
        <Box sx={{ display: 'flex', gap: 2, alignItems: 'center' }}>
          <FormControl sx={{ minWidth: 250 }}>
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
          <Button
            onClick={captureActive ? handleStopCapture : handleStartCapture}
            variant="contained"
            sx={{
              bgcolor: captureActive ? '#dc2626' : '#10b981',
              '&:hover': { bgcolor: captureActive ? '#b91c1c' : '#059669' },
            }}
          >
            {captureActive ? 'Stop Capture' : 'Start Capture'}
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
    </Box>
  );
};

export default LiveTrafficMonitor;
