import React, { useState, useEffect } from 'react'
import { Paper, Typography, Button, Grid, Card, CardContent, Select, MenuItem, FormControl, InputLabel, LinearProgress, Chip } from '@mui/material'
import { PlayArrow, Stop, Refresh, TrendingUp } from '@mui/icons-material'
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from 'recharts'
import { rlAPI } from '../services/api'
import toast from 'react-hot-toast'

const RLSandbox = () => {
  const [policies, setPolicies] = useState([])
  const [selectedPolicy, setSelectedPolicy] = useState('')
  const [simulation, setSimulation] = useState(null)
  const [running, setRunning] = useState(false)
  const [episodes, setEpisodes] = useState([])
  const [stats, setStats] = useState(null)

  useEffect(() => {
    loadPolicies()
  }, [])

  const loadPolicies = async () => {
    try {
      const response = await rlAPI.getPolicies()
      setPolicies(response.data.policies || [])
      if (response.data.policies?.length > 0) {
        setSelectedPolicy(response.data.policies[0].id)
      }
    } catch (error) {
      toast.error('Failed to load RL policies')
    }
  }

  const startSimulation = async () => {
    if (!selectedPolicy) {
      toast.error('Please select a policy first')
      return
    }

    setRunning(true)
    try {
      const response = await rlAPI.simulate({
        policy_id: selectedPolicy,
        episodes: 100,
        environment: 'ids_attack_mitigation'
      })
      
      setSimulation(response.data)
      setEpisodes(response.data.episode_rewards || [])
      setStats(response.data.statistics)
      toast.success('Simulation completed successfully')
    } catch (error) {
      toast.error('Simulation failed')
    } finally {
      setRunning(false)
    }
  }

  const stopSimulation = () => {
    setRunning(false)
    toast.info('Simulation stopped')
  }

  const resetSimulation = () => {
    setSimulation(null)
    setEpisodes([])
    setStats(null)
    toast.success('Simulation reset')
  }

  const getRewardColor = (reward) => {
    if (reward > 80) return 'success'
    if (reward > 50) return 'warning'
    return 'error'
  }

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold text-white">RL Sandbox</h1>
          <p className="text-gray-400 mt-1">Test and evaluate reinforcement learning policies</p>
        </div>
        <div className="flex gap-2">
          <Button
            variant="contained"
            color="primary"
            startIcon={<PlayArrow />}
            onClick={startSimulation}
            disabled={running || !selectedPolicy}
          >
            Run Simulation
          </Button>
          <Button
            variant="outlined"
            color="secondary"
            startIcon={<Stop />}
            onClick={stopSimulation}
            disabled={!running}
          >
            Stop
          </Button>
          <Button
            variant="outlined"
            startIcon={<Refresh />}
            onClick={resetSimulation}
          >
            Reset
          </Button>
        </div>
      </div>

      {/* Policy Selection */}
      <Paper className="p-6 bg-gray-800">
        <Typography variant="h6" className="text-white mb-4">
          Select RL Policy
        </Typography>
        <Grid container spacing={3}>
          <Grid item xs={12} md={6}>
            <FormControl fullWidth>
              <InputLabel className="text-gray-400">Policy</InputLabel>
              <Select
                value={selectedPolicy}
                onChange={(e) => setSelectedPolicy(e.target.value)}
                className="text-white"
              >
                {policies.map((policy) => (
                  <MenuItem key={policy.id} value={policy.id}>
                    {policy.name} - {policy.algorithm}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
          </Grid>
          <Grid item xs={12} md={6}>
            {selectedPolicy && policies.find(p => p.id === selectedPolicy) && (
              <div className="text-gray-300">
                <p><strong>Algorithm:</strong> {policies.find(p => p.id === selectedPolicy).algorithm}</p>
                <p><strong>Status:</strong> <Chip label={policies.find(p => p.id === selectedPolicy).status} color="primary" size="small" /></p>
              </div>
            )}
          </Grid>
        </Grid>
      </Paper>

      {/* Simulation Progress */}
      {running && (
        <Paper className="p-6 bg-gray-800">
          <Typography variant="h6" className="text-white mb-4">
            Simulation Running...
          </Typography>
          <LinearProgress />
        </Paper>
      )}

      {/* Statistics */}
      {stats && (
        <Grid container spacing={3}>
          <Grid item xs={12} sm={6} md={3}>
            <Card className="bg-gradient-to-br from-blue-600 to-blue-800">
              <CardContent>
                <Typography variant="h6" className="text-white">Avg Reward</Typography>
                <Typography variant="h3" className="text-white font-bold">
                  {stats.avg_reward.toFixed(1)}
                </Typography>
              </CardContent>
            </Card>
          </Grid>
          <Grid item xs={12} sm={6} md={3}>
            <Card className="bg-gradient-to-br from-green-600 to-green-800">
              <CardContent>
                <Typography variant="h6" className="text-white">Max Reward</Typography>
                <Typography variant="h3" className="text-white font-bold">
                  {stats.max_reward.toFixed(1)}
                </Typography>
              </CardContent>
            </Card>
          </Grid>
          <Grid item xs={12} sm={6} md={3}>
            <Card className="bg-gradient-to-br from-purple-600 to-purple-800">
              <CardContent>
                <Typography variant="h6" className="text-white">Success Rate</Typography>
                <Typography variant="h3" className="text-white font-bold">
                  {stats.success_rate}%
                </Typography>
              </CardContent>
            </Card>
          </Grid>
          <Grid item xs={12} sm={6} md={3}>
            <Card className="bg-gradient-to-br from-orange-600 to-orange-800">
              <CardContent>
                <Typography variant="h6" className="text-white">Episodes</Typography>
                <Typography variant="h3" className="text-white font-bold">
                  {stats.total_episodes}
                </Typography>
              </CardContent>
            </Card>
          </Grid>
        </Grid>
      )}

      {/* Reward Chart */}
      {episodes.length > 0 && (
        <Paper className="p-6 bg-gray-800">
          <Typography variant="h6" className="text-white mb-4">
            Episode Rewards Over Time
          </Typography>
          <ResponsiveContainer width="100%" height={300}>
            <LineChart data={episodes}>
              <CartesianGrid strokeDasharray="3 3" stroke="#444" />
              <XAxis dataKey="episode" stroke="#888" />
              <YAxis stroke="#888" />
              <Tooltip contentStyle={{ backgroundColor: '#1f2937', border: 'none' }} />
              <Legend />
              <Line type="monotone" dataKey="reward" stroke="#3b82f6" strokeWidth={2} />
              <Line type="monotone" dataKey="avg_reward" stroke="#10b981" strokeWidth={2} strokeDasharray="5 5" />
            </LineChart>
          </ResponsiveContainer>
        </Paper>
      )}

      {/* Action Distribution */}
      {simulation && simulation.action_distribution && (
        <Paper className="p-6 bg-gray-800">
          <Typography variant="h6" className="text-white mb-4">
            Action Distribution
          </Typography>
          <Grid container spacing={2}>
            {Object.entries(simulation.action_distribution).map(([action, count]) => (
              <Grid item xs={6} md={3} key={action}>
                <div className="bg-gray-700 p-4 rounded">
                  <Typography variant="body2" className="text-gray-400">{action}</Typography>
                  <Typography variant="h5" className="text-white font-bold">{count}</Typography>
                </div>
              </Grid>
            ))}
          </Grid>
        </Paper>
      )}
    </div>
  )
}

export default RLSandbox
