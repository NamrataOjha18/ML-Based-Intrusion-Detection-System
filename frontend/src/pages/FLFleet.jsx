import React, { useState, useEffect } from 'react'
import { Paper, Typography, Button, Grid, Card, CardContent, Chip, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, LinearProgress } from '@mui/material'
import { PlayArrow, Stop, Refresh, CloudQueue, CheckCircle, Error, Schedule } from '@mui/icons-material'
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer, LineChart, Line } from 'recharts'
import { flAPI } from '../services/api'
import toast from 'react-hot-toast'

const FLFleet = () => {
  const [status, setStatus] = useState(null)
  const [clients, setClients] = useState([])
  const [metrics, setMetrics] = useState(null)
  const [training, setTraining] = useState(false)
  const [currentRound, setCurrentRound] = useState(0)

  useEffect(() => {
    loadFleetStatus()
    loadClients()
    loadMetrics()

    // Poll for updates every 5 seconds
    const interval = setInterval(() => {
      if (training) {
        loadFleetStatus()
        loadClients()
        loadMetrics()
      }
    }, 5000)

    return () => clearInterval(interval)
  }, [training])

  const loadFleetStatus = async () => {
    try {
      const response = await flAPI.getStatus()
      setStatus(response.data)
      setCurrentRound(response.data.current_round || 0)
      setTraining(response.data.is_training || false)
    } catch (error) {
      toast.error('Failed to load FL status')
    }
  }

  const loadClients = async () => {
    try {
      const response = await flAPI.getClients()
      setClients(response.data.clients || [])
    } catch (error) {
      toast.error('Failed to load clients')
    }
  }

  const loadMetrics = async () => {
    try {
      const response = await flAPI.getMetrics()
      setMetrics(response.data)
    } catch (error) {
      // Silently fail for metrics
    }
  }

  const startTraining = async () => {
    try {
      setTraining(true)
      await flAPI.startRound({
        num_rounds: 10,
        min_clients: 2,
        min_samples: 100
      })
      toast.success('Federated training started')
      loadFleetStatus()
    } catch (error) {
      toast.error('Failed to start training')
      setTraining(false)
    }
  }

  const stopTraining = () => {
    setTraining(false)
    toast.info('Training stopped')
  }

  const getClientStatusIcon = (status) => {
    switch (status) {
      case 'active':
        return <CheckCircle className="text-green-500" />
      case 'training':
        return <Schedule className="text-blue-500" />
      case 'error':
        return <Error className="text-red-500" />
      default:
        return <CloudQueue className="text-gray-500" />
    }
  }

  const getClientStatusColor = (status) => {
    switch (status) {
      case 'active':
        return 'success'
      case 'training':
        return 'primary'
      case 'error':
        return 'error'
      default:
        return 'default'
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold text-white">Federated Learning Fleet</h1>
          <p className="text-gray-400 mt-1">Monitor and manage distributed training clients</p>
        </div>
        <div className="flex gap-2">
          <Button
            variant="contained"
            color="primary"
            startIcon={<PlayArrow />}
            onClick={startTraining}
            disabled={training}
          >
            Start Round
          </Button>
          <Button
            variant="outlined"
            color="secondary"
            startIcon={<Stop />}
            onClick={stopTraining}
            disabled={!training}
          >
            Stop
          </Button>
          <Button
            variant="outlined"
            startIcon={<Refresh />}
            onClick={() => {
              loadFleetStatus()
              loadClients()
              loadMetrics()
            }}
          >
            Refresh
          </Button>
        </div>
      </div>

      {/* Status Overview */}
      <Grid container spacing={3}>
        <Grid item xs={12} sm={6} md={3}>
          <Card className="bg-gradient-to-br from-blue-600 to-blue-800">
            <CardContent>
              <Typography variant="h6" className="text-white">Total Clients</Typography>
              <Typography variant="h3" className="text-white font-bold">
                {clients.length}
              </Typography>
              <Typography variant="body2" className="text-blue-200">
                {clients.filter(c => c.status === 'active').length} active
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <Card className="bg-gradient-to-br from-green-600 to-green-800">
            <CardContent>
              <Typography variant="h6" className="text-white">Current Round</Typography>
              <Typography variant="h3" className="text-white font-bold">
                {currentRound}
              </Typography>
              <Typography variant="body2" className="text-green-200">
                {status?.total_rounds || 10} total rounds
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <Card className="bg-gradient-to-br from-purple-600 to-purple-800">
            <CardContent>
              <Typography variant="h6" className="text-white">Global Accuracy</Typography>
              <Typography variant="h3" className="text-white font-bold">
                {metrics?.global_accuracy ? `${(metrics.global_accuracy * 100).toFixed(1)}%` : 'N/A'}
              </Typography>
              <Typography variant="body2" className="text-purple-200">
                Aggregated model
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <Card className="bg-gradient-to-br from-orange-600 to-orange-800">
            <CardContent>
              <Typography variant="h6" className="text-white">Total Samples</Typography>
              <Typography variant="h3" className="text-white font-bold">
                {status?.total_samples?.toLocaleString() || '0'}
              </Typography>
              <Typography variant="body2" className="text-orange-200">
                Across all clients
              </Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Training Progress */}
      {training && (
        <Paper className="p-6 bg-gray-800">
          <Typography variant="h6" className="text-white mb-4">
            Training Progress - Round {currentRound}/{status?.total_rounds || 10}
          </Typography>
          <LinearProgress 
            variant="determinate" 
            value={(currentRound / (status?.total_rounds || 10)) * 100} 
            className="mb-2"
          />
          <Typography variant="body2" className="text-gray-400">
            {clients.filter(c => c.status === 'training').length} clients currently training
          </Typography>
        </Paper>
      )}

      {/* Clients Table */}
      <Paper className="bg-gray-800">
        <div className="p-6">
          <Typography variant="h6" className="text-white mb-4">
            Client Status
          </Typography>
          <TableContainer>
            <Table>
              <TableHead>
                <TableRow>
                  <TableCell className="text-gray-400">Status</TableCell>
                  <TableCell className="text-gray-400">Client ID</TableCell>
                  <TableCell className="text-gray-400">Location</TableCell>
                  <TableCell className="text-gray-400">Samples</TableCell>
                  <TableCell className="text-gray-400">Accuracy</TableCell>
                  <TableCell className="text-gray-400">Last Update</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {clients.map((client) => (
                  <TableRow key={client.id} className="hover:bg-gray-700">
                    <TableCell>
                      <div className="flex items-center gap-2">
                        {getClientStatusIcon(client.status)}
                        <Chip 
                          label={client.status} 
                          color={getClientStatusColor(client.status)} 
                          size="small" 
                        />
                      </div>
                    </TableCell>
                    <TableCell className="text-white">{client.id}</TableCell>
                    <TableCell className="text-gray-300">{client.location}</TableCell>
                    <TableCell className="text-gray-300">{client.num_samples?.toLocaleString()}</TableCell>
                    <TableCell className="text-gray-300">
                      {client.local_accuracy ? `${(client.local_accuracy * 100).toFixed(1)}%` : 'N/A'}
                    </TableCell>
                    <TableCell className="text-gray-400">{client.last_seen}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </div>
      </Paper>

      {/* Metrics Charts */}
      {metrics && (
        <Grid container spacing={3}>
          <Grid item xs={12} md={6}>
            <Paper className="p-6 bg-gray-800">
              <Typography variant="h6" className="text-white mb-4">
                Accuracy Over Rounds
              </Typography>
              <ResponsiveContainer width="100%" height={250}>
                <LineChart data={metrics.round_history || []}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#444" />
                  <XAxis dataKey="round" stroke="#888" />
                  <YAxis stroke="#888" />
                  <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: 'none' }} />
                  <Legend />
                  <Line type="monotone" dataKey="accuracy" stroke="#3b82f6" strokeWidth={2} name="Global Accuracy" />
                </LineChart>
              </ResponsiveContainer>
            </Paper>
          </Grid>
          <Grid item xs={12} md={6}>
            <Paper className="p-6 bg-gray-800">
              <Typography variant="h6" className="text-white mb-4">
                Client Contributions
              </Typography>
              <ResponsiveContainer width="100%" height={250}>
                <BarChart data={clients}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#444" />
                  <XAxis dataKey="id" stroke="#888" />
                  <YAxis stroke="#888" />
                  <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: 'none' }} />
                  <Legend />
                  <Bar dataKey="num_samples" fill="#10b981" name="Samples" />
                </BarChart>
              </ResponsiveContainer>
            </Paper>
          </Grid>
        </Grid>
      )}
    </div>
  )
}

export default FLFleet
