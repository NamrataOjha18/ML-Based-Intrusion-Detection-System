import React, { useState, useEffect } from 'react'
import { 
  Paper, Grid, Button, CircularProgress, Typography, Dialog, DialogTitle, 
  DialogContent, DialogActions, TextField, Select, MenuItem, FormControl, 
  InputLabel, Box, Chip, IconButton, Tooltip, Alert, LinearProgress,
  Table, TableBody, TableCell, TableContainer, TableHead, TableRow
} from '@mui/material'
import { 
  PlayArrow, Upload, CloudUpload, Storage, Stop, Delete, 
  HowToVote, CheckCircle, Cancel, Timeline 
} from '@mui/icons-material'
import { modelsAPI } from '../services/api'
import toast from 'react-hot-toast'

const ModelManagement = () => {
  const [models, setModels] = useState([])
  const [datasets, setDatasets] = useState([])
  const [loading, setLoading] = useState(true)
  const [training, setTraining] = useState(false)
  const [uploadModelDialog, setUploadModelDialog] = useState(false)
  const [uploadDatasetDialog, setUploadDatasetDialog] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [consensusDialog, setConsensusDialog] = useState(false)
  const [consensusResult, setConsensusResult] = useState(null)
  const [predicting, setPredicting] = useState(false)
  const [ensembles, setEnsembles] = useState({})
  const [showEnsembles, setShowEnsembles] = useState(false)
  
  // Upload form states
  const [modelFile, setModelFile] = useState(null)
  const [modelName, setModelName] = useState('')
  const [modelVersion, setModelVersion] = useState('1.0.0')
  const [modelAlgorithm, setModelAlgorithm] = useState('Random Forest')
  const [modelDescription, setModelDescription] = useState('')
  
  const [datasetFile, setDatasetFile] = useState(null)
  const [datasetName, setDatasetName] = useState('')
  const [datasetType, setDatasetType] = useState('training')
  const [datasetDescription, setDatasetDescription] = useState('')

  useEffect(() => {
    loadModels()
    loadDatasets()
    loadEnsembles()
  }, [])

  const loadModels = async () => {
    try {
      const response = await modelsAPI.getAll()
      setModels(response.data.models || [])
    } catch (error) {
      toast.error('Failed to load models')
    } finally {
      setLoading(false)
    }
  }

  const loadDatasets = async () => {
    try {
      const response = await modelsAPI.getDatasets()
      setDatasets(response.data.datasets || [])
    } catch (error) {
      console.error('Failed to load datasets')
    }
  }

  const loadEnsembles = async () => {
    try {
      const response = await modelsAPI.getEnsembles()
      setEnsembles(response.data.ensembles || {})
    } catch (error) {
      console.error('Failed to load ensembles')
    }
  }

  const handleTrain = async () => {
    setTraining(true)
    try {
      const response = await modelsAPI.train({ dataset: 'NSL-KDD', epochs: 50 })
      toast.success(response.data.message || 'Training started successfully')
      setTimeout(loadModels, 2000)
    } catch (error) {
      toast.error('Failed to start training')
    } finally {
      setTraining(false)
    }
  }

  const handleUploadModel = async () => {
    if (!modelFile || !modelName) {
      toast.error('Please select a file and enter model name')
      return
    }

    setUploading(true)
    const formData = new FormData()
    formData.append('file', modelFile)
    formData.append('name', modelName)
    formData.append('version', modelVersion)
    formData.append('algorithm', modelAlgorithm)
    formData.append('description', modelDescription)

    try {
      const response = await modelsAPI.upload(formData)
      toast.success(response.data.message || 'Model uploaded successfully!')
      setUploadModelDialog(false)
      resetModelForm()
      loadModels()
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Upload failed')
    } finally {
      setUploading(false)
    }
  }

  const handleUploadDataset = async () => {
    if (!datasetFile || !datasetName) {
      toast.error('Please select a file and enter dataset name')
      return
    }

    setUploading(true)
    const formData = new FormData()
    formData.append('file', datasetFile)
    formData.append('name', datasetName)
    formData.append('dataset_type', datasetType)
    formData.append('description', datasetDescription)

    try {
      const response = await modelsAPI.uploadDataset(formData)
      toast.success(response.data.message || 'Dataset uploaded successfully!')
      setUploadDatasetDialog(false)
      resetDatasetForm()
      loadDatasets()
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Upload failed')
    } finally {
      setUploading(false)
    }
  }

  const resetModelForm = () => {
    setModelFile(null)
    setModelName('')
    setModelVersion('1.0.0')
    setModelAlgorithm('Random Forest')
    setModelDescription('')
  }

  const resetDatasetForm = () => {
    setDatasetFile(null)
    setDatasetName('')
    setDatasetType('training')
    setDatasetDescription('')
  }

  const handleDeploy = async (modelId) => {
    try {
      const response = await modelsAPI.deploy(modelId)
      toast.success(response.data.message || 'Model deployed successfully!')
      loadModels()
    } catch (error) {
      toast.error('Failed to deploy model')
    }
  }

  const handleStop = async (modelId) => {
    try {
      const response = await modelsAPI.stop(modelId)
      toast.success(response.data.message || 'Model stopped successfully!')
      loadModels()
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Failed to stop model')
    }
  }

  const handleRemove = async (modelId) => {
    if (!window.confirm('Are you sure you want to remove this model? This action cannot be undone.')) {
      return
    }
    
    try {
      const response = await modelsAPI.remove(modelId)
      toast.success(response.data.message || 'Model removed successfully!')
      loadModels()
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Failed to remove model')
    }
  }

  const handleConsensusPredict = async () => {
    const deployedCount = models.filter(m => m.status === 'deployed').length
    if (deployedCount === 0) {
      toast.error('No models are deployed. Deploy at least one model first.')
      return
    }

    setPredicting(true)
    setConsensusDialog(true)
    
    try {
      // Simulate traffic data for prediction
      const trafficData = {
        src_ip: '192.168.1.100',
        dst_ip: '10.0.0.5',
        protocol: 'TCP',
        src_port: 45123,
        dst_port: 80,
        packet_size: 1460,
        flags: 'SYN'
      }
      
      const response = await modelsAPI.consensusPredict(trafficData)
      setConsensusResult(response.data)
      toast.success('Consensus prediction completed!')
    } catch (error) {
      toast.error(error.response?.data?.detail || 'Consensus prediction failed')
      setConsensusDialog(false)
    } finally {
      setPredicting(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-3xl font-bold text-white">Model Management</h1>
          <p className="text-gray-400 mt-1">Train, upload, and deploy ML models</p>
        </div>
        <div className="flex gap-2">
          <Button
            variant="outlined"
            startIcon={<HowToVote />}
            onClick={handleConsensusPredict}
            className="text-cyan-400 border-cyan-400"
            disabled={models.filter(m => m.status === 'deployed').length === 0}
          >
            Consensus Predict
          </Button>
          <Button
            variant="outlined"
            startIcon={<CloudUpload />}
            onClick={() => setUploadDatasetDialog(true)}
            className="text-purple-400 border-purple-400"
          >
            Upload Dataset
          </Button>
          <Button
            variant="outlined"
            startIcon={<Upload />}
            onClick={() => setUploadModelDialog(true)}
            className="text-green-400 border-green-400"
          >
            Upload Model
          </Button>
          <Button
            variant="contained"
            startIcon={training ? <CircularProgress size={20} /> : <PlayArrow />}
            onClick={handleTrain}
            disabled={training}
            className="bg-blue-600 hover:bg-blue-700"
          >
            {training ? 'Training...' : 'Train Local'}
          </Button>
        </div>
      </div>

      {/* Datasets Section */}
      {datasets.length > 0 && (
        <Paper className="p-4 bg-gray-800">
          <div className="flex items-center gap-2 mb-3">
            <Storage className="text-purple-400" />
            <Typography variant="h6" className="text-white">
              Uploaded Datasets ({datasets.length})
            </Typography>
          </div>
          <div className="flex gap-2 flex-wrap">
            {datasets.map((dataset, idx) => (
              <Chip
                key={idx}
                label={`${dataset.name} (${dataset.file_size_mb} MB)`}
                className="bg-gray-700 text-white"
                size="small"
              />
            ))}
          </div>
        </Paper>
      )}

      {/* Specialized Ensembles Section */}
      {Object.keys(ensembles).length > 0 && (
        <Paper className="p-4 bg-gray-800">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Timeline className="text-cyan-400" />
              <Typography variant="h6" className="text-white">
                Specialized Model Ensembles
              </Typography>
            </div>
            <Button
              size="small"
              onClick={() => setShowEnsembles(!showEnsembles)}
              className="text-cyan-400"
            >
              {showEnsembles ? 'Hide' : 'Show'} Details
            </Button>
          </div>
          {showEnsembles && (
            <Grid container spacing={2}>
              {Object.entries(ensembles).map(([category, data]) => (
                data.model_count > 0 && (
                  <Grid item xs={12} md={6} lg={4} key={category}>
                    <Paper className="p-3 bg-gray-700">
                      <Typography variant="subtitle1" className="text-white font-bold mb-1">
                        {category.toUpperCase().replace('_', ' ')}
                      </Typography>
                      <Typography variant="caption" className="text-gray-400 block mb-2">
                        {data.model_count} specialist(s) • {(data.avg_accuracy * 100).toFixed(1)}% avg accuracy
                      </Typography>
                      <div className="flex flex-wrap gap-1">
                        {data.models.map((model, idx) => (
                          <Chip
                            key={idx}
                            label={model.algorithm}
                            size="small"
                            className="bg-cyan-900 text-cyan-200"
                          />
                        ))}
                      </div>
                    </Paper>
                  </Grid>
                )
              ))}
            </Grid>
          )}
        </Paper>
      )}

      {/* Models Grid */}
      <Grid container spacing={3}>
        {models.map((model) => (
          <Grid item xs={12} md={6} lg={4} key={model.id}>
            <Paper className="p-6 bg-gray-800">
              <div className="flex justify-between items-start mb-2">
                <Typography variant="h6" className="text-white">
                  {model.name}
                </Typography>
                <Chip 
                  label={model.status} 
                  size="small"
                  className={`
                    ${model.status === 'deployed' ? 'bg-green-600' : ''}
                    ${model.status === 'training' ? 'bg-yellow-600' : ''}
                    ${model.status === 'uploaded' ? 'bg-blue-600' : ''}
                    text-white
                  `}
                />
              </div>
              
              <Typography variant="body2" className="text-gray-400 mb-1">
                v{model.version} • {model.algorithm}
              </Typography>
              
              {model.file_size_mb && (
                <Typography variant="caption" className="text-gray-500 block mb-3">
                  {model.file_format?.toUpperCase()} • {model.file_size_mb} MB
                </Typography>
              )}

              {/* Specialization Tags */}
              {model.specialization && model.specialization.length > 0 && (
                <div className="mb-3">
                  <Typography variant="caption" className="text-gray-400 block mb-1">
                    Specializations:
                  </Typography>
                  <div className="flex flex-wrap gap-1">
                    {model.specialization.map((spec, idx) => (
                      <Chip
                        key={idx}
                        label={spec.replace('_', ' ')}
                        size="small"
                        className="bg-cyan-900 text-cyan-200 text-xs"
                      />
                    ))}
                  </div>
                </div>
              )}
              
              {model.accuracy && (
                <div className="grid grid-cols-2 gap-4 mb-4 mt-3">
                  <div>
                    <p className="text-gray-400 text-sm">Accuracy</p>
                    <p className="text-white text-xl font-bold">
                      {(model.accuracy * 100).toFixed(2)}%
                    </p>
                  </div>
                  <div>
                    <p className="text-gray-400 text-sm">F1 Score</p>
                    <p className="text-white text-xl font-bold">
                      {(model.f1_score * 100).toFixed(2)}%
                    </p>
                  </div>
                </div>
              )}

              <div className="flex space-x-2 mt-4">
                <Button
                  variant="outlined"
                  size="small"
                  className="text-blue-400 border-blue-400"
                  disabled={!model.accuracy}
                >
                  Metrics
                </Button>
                {model.status !== 'deployed' && (
                  <Button
                    variant="contained"
                    size="small"
                    className="bg-green-600 hover:bg-green-700"
                    onClick={() => handleDeploy(model.id)}
                  >
                    Deploy
                  </Button>
                )}
                {model.status === 'deployed' && (
                  <Button
                    variant="contained"
                    size="small"
                    startIcon={<Stop />}
                    className="bg-orange-600 hover:bg-orange-700"
                    onClick={() => handleStop(model.id)}
                  >
                    Stop
                  </Button>
                )}
                <Tooltip title="Remove Model">
                  <IconButton
                    size="small"
                    onClick={() => handleRemove(model.id)}
                    className="text-red-400"
                  >
                    <Delete />
                  </IconButton>
                </Tooltip>
              </div>
            </Paper>
          </Grid>
        ))}
      </Grid>

      {/* Upload Model Dialog */}
      <Dialog 
        open={uploadModelDialog} 
        onClose={() => !uploading && setUploadModelDialog(false)}
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle className="bg-gray-800 text-white">
          Upload Trained Model
        </DialogTitle>
        <DialogContent className="bg-gray-800">
          <Box className="space-y-4 mt-4">
            <Button
              variant="outlined"
              component="label"
              fullWidth
              className="text-white border-gray-600 h-24"
            >
              <div className="text-center">
                <Upload className="mb-2" />
                <div>{modelFile ? modelFile.name : 'Select Model File'}</div>
                <div className="text-xs text-gray-400 mt-1">
                  .onnx, .h5, .pkl, .pt, .pth, .joblib
                </div>
              </div>
              <input
                type="file"
                hidden
                accept=".onnx,.h5,.pkl,.pt,.pth,.joblib"
                onChange={(e) => setModelFile(e.target.files[0])}
              />
            </Button>

            <TextField
              label="Model Name"
              fullWidth
              value={modelName}
              onChange={(e) => setModelName(e.target.value)}
              placeholder="e.g., Random Forest Classifier"
              className="bg-gray-700"
              InputProps={{ className: 'text-white' }}
              InputLabelProps={{ className: 'text-gray-400' }}
            />

            <TextField
              label="Version"
              fullWidth
              value={modelVersion}
              onChange={(e) => setModelVersion(e.target.value)}
              placeholder="1.0.0"
              className="bg-gray-700"
              InputProps={{ className: 'text-white' }}
              InputLabelProps={{ className: 'text-gray-400' }}
            />

            <FormControl fullWidth>
              <InputLabel className="text-gray-400">Algorithm</InputLabel>
              <Select
                value={modelAlgorithm}
                onChange={(e) => setModelAlgorithm(e.target.value)}
                className="text-white bg-gray-700"
              >
                <MenuItem value="Random Forest">Random Forest</MenuItem>
                <MenuItem value="XGBoost">XGBoost</MenuItem>
                <MenuItem value="LSTM">LSTM Neural Network</MenuItem>
                <MenuItem value="CNN">CNN</MenuItem>
                <MenuItem value="Transformer">Transformer</MenuItem>
                <MenuItem value="SVM">SVM</MenuItem>
                <MenuItem value="Other">Other</MenuItem>
              </Select>
            </FormControl>

            <TextField
              label="Description (Optional)"
              fullWidth
              multiline
              rows={2}
              value={modelDescription}
              onChange={(e) => setModelDescription(e.target.value)}
              placeholder="Trained on Google Colab with NSL-KDD dataset"
              className="bg-gray-700"
              InputProps={{ className: 'text-white' }}
              InputLabelProps={{ className: 'text-gray-400' }}
            />
          </Box>
        </DialogContent>
        <DialogActions className="bg-gray-800">
          <Button onClick={() => setUploadModelDialog(false)} disabled={uploading}>
            Cancel
          </Button>
          <Button 
            onClick={handleUploadModel} 
            variant="contained" 
            disabled={uploading || !modelFile || !modelName}
            className="bg-green-600"
          >
            {uploading ? <CircularProgress size={20} /> : 'Upload'}
          </Button>
        </DialogActions>
      </Dialog>

      {/* Upload Dataset Dialog */}
      <Dialog 
        open={uploadDatasetDialog} 
        onClose={() => !uploading && setUploadDatasetDialog(false)}
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle className="bg-gray-800 text-white">
          Upload Dataset for Training
        </DialogTitle>
        <DialogContent className="bg-gray-800">
          <Box className="space-y-4 mt-4">
            <Button
              variant="outlined"
              component="label"
              fullWidth
              className="text-white border-gray-600 h-24"
            >
              <div className="text-center">
                <CloudUpload className="mb-2" />
                <div>{datasetFile ? datasetFile.name : 'Select Dataset File'}</div>
                <div className="text-xs text-gray-400 mt-1">
                  .csv, .pcap, .pcapng, .parquet, .json
                </div>
              </div>
              <input
                type="file"
                hidden
                accept=".csv,.pcap,.pcapng,.parquet,.json"
                onChange={(e) => setDatasetFile(e.target.files[0])}
              />
            </Button>

            <TextField
              label="Dataset Name"
              fullWidth
              value={datasetName}
              onChange={(e) => setDatasetName(e.target.value)}
              placeholder="e.g., Custom Network Traffic"
              className="bg-gray-700"
              InputProps={{ className: 'text-white' }}
              InputLabelProps={{ className: 'text-gray-400' }}
            />

            <FormControl fullWidth>
              <InputLabel className="text-gray-400">Dataset Type</InputLabel>
              <Select
                value={datasetType}
                onChange={(e) => setDatasetType(e.target.value)}
                className="text-white bg-gray-700"
              >
                <MenuItem value="training">Training</MenuItem>
                <MenuItem value="validation">Validation</MenuItem>
                <MenuItem value="test">Test</MenuItem>
              </Select>
            </FormControl>

            <TextField
              label="Description (Optional)"
              fullWidth
              multiline
              rows={2}
              value={datasetDescription}
              onChange={(e) => setDatasetDescription(e.target.value)}
              placeholder="Dataset captured from production environment"
              className="bg-gray-700"
              InputProps={{ className: 'text-white' }}
              InputLabelProps={{ className: 'text-gray-400' }}
            />
          </Box>
        </DialogContent>
        <DialogActions className="bg-gray-800">
          <Button onClick={() => setUploadDatasetDialog(false)} disabled={uploading}>
            Cancel
          </Button>
          <Button 
            onClick={handleUploadDataset} 
            variant="contained" 
            disabled={uploading || !datasetFile || !datasetName}
            className="bg-purple-600"
          >
            {uploading ? <CircularProgress size={20} /> : 'Upload'}
          </Button>
        </DialogActions>
      </Dialog>

      {/* Consensus Prediction Dialog */}
      <Dialog 
        open={consensusDialog} 
        onClose={() => !predicting && setConsensusDialog(false)}
        maxWidth="md"
        fullWidth
      >
        <DialogTitle className="bg-gray-800 text-white">
          <div className="flex items-center gap-2">
            <HowToVote className="text-cyan-400" />
            Model Consensus Prediction
          </div>
        </DialogTitle>
        <DialogContent className="bg-gray-800">
          {predicting ? (
            <Box className="text-center py-8">
              <CircularProgress size={60} className="text-cyan-400" />
              <Typography className="text-white mt-4">
                All models are analyzing the traffic...
              </Typography>
            </Box>
          ) : consensusResult && (
            <Box className="space-y-4 mt-4">
              {/* Final Decision */}
              <Alert 
                severity={consensusResult.consensus_decision === 'attack' ? 'error' : 'success'}
                icon={consensusResult.consensus_decision === 'attack' ? <Cancel /> : <CheckCircle />}
                className="text-lg font-bold"
              >
                <div className="flex justify-between items-center">
                  <span>
                    Consensus: {consensusResult.consensus_decision.toUpperCase()}
                  </span>
                  <span>
                    Confidence: {(consensusResult.confidence * 100).toFixed(1)}%
                  </span>
                </div>
              </Alert>

              {/* Vote Statistics */}
              <Paper className="p-4 bg-gray-700">
                <div className="flex justify-between items-center mb-3">
                  <Typography variant="h6" className="text-white">
                    Voting Results
                  </Typography>
                  {consensusResult.suspected_category && (
                    <Chip
                      label={`Category: ${consensusResult.suspected_category.toUpperCase().replace('_', ' ')}`}
                      size="small"
                      className="bg-cyan-900 text-cyan-200"
                    />
                  )}
                </div>
                
                <Grid container spacing={2}>
                  <Grid item xs={4}>
                    <Box className="text-center">
                      <Typography className="text-red-400 text-3xl font-bold">
                        {consensusResult.vote_count.attack}
                      </Typography>
                      <Typography className="text-gray-400">Attack Votes</Typography>
                    </Box>
                  </Grid>
                  <Grid item xs={4}>
                    <Box className="text-center">
                      <Typography className="text-green-400 text-3xl font-bold">
                        {consensusResult.vote_count.normal}
                      </Typography>
                      <Typography className="text-gray-400">Normal Votes</Typography>
                    </Box>
                  </Grid>
                  <Grid item xs={4}>
                    <Box className="text-center">
                      <Typography className="text-cyan-400 text-3xl font-bold">
                        {consensusResult.vote_count.specialists || 0}
                      </Typography>
                      <Typography className="text-gray-400">Specialists</Typography>
                    </Box>
                  </Grid>
                </Grid>
                
                <Box className="mt-4">
                  <div className="flex justify-between text-sm text-gray-400 mb-1">
                    <span>Attack Ratio: {(consensusResult.attack_ratio * 100).toFixed(1)}%</span>
                    <span>Agreement: {consensusResult.agreement_level}</span>
                  </div>
                  <LinearProgress 
                    variant="determinate" 
                    value={consensusResult.attack_ratio * 100}
                    className="h-2 rounded"
                    sx={{
                      backgroundColor: '#4ade80',
                      '& .MuiLinearProgress-bar': {
                        backgroundColor: '#ef4444'
                      }
                    }}
                  />
                </Box>

                <Box className="mt-3 text-sm text-gray-400">
                  <div className="flex justify-between">
                    <span>Ensemble Type:</span>
                    <span className="text-cyan-400 font-bold">
                      {consensusResult.ensemble_type?.toUpperCase() || 'GENERAL'}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span>Weighted Attack Score:</span>
                    <span className="text-red-400 font-bold">
                      {consensusResult.weighted_votes.attack_weight.toFixed(3)}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span>Weighted Normal Score:</span>
                    <span className="text-green-400 font-bold">
                      {consensusResult.weighted_votes.normal_weight.toFixed(3)}
                    </span>
                  </div>
                </Box>
              </Paper>

              {/* Individual Model Predictions */}
              <Paper className="bg-gray-700">
                <Typography variant="h6" className="text-white p-3 pb-0">
                  Individual Model Votes
                </Typography>
                <TableContainer>
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell className="text-gray-400">Model</TableCell>
                        <TableCell className="text-gray-400">Algorithm</TableCell>
                        <TableCell className="text-gray-400">Specialist</TableCell>
                        <TableCell className="text-gray-400">Vote</TableCell>
                        <TableCell className="text-gray-400">Confidence</TableCell>
                        <TableCell className="text-gray-400">Weight</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {consensusResult.model_predictions.map((pred, idx) => (
                        <TableRow key={idx} className={pred.is_specialist ? 'bg-cyan-950' : ''}>
                          <TableCell className="text-white">
                            {pred.model_name}
                            {pred.is_specialist && (
                              <Chip
                                label="SPECIALIST"
                                size="small"
                                className="ml-2 bg-cyan-600 text-white text-xs"
                              />
                            )}
                          </TableCell>
                          <TableCell className="text-gray-300">
                            {pred.algorithm}
                          </TableCell>
                          <TableCell>
                            {pred.is_specialist ? (
                              <CheckCircle className="text-cyan-400" fontSize="small" />
                            ) : (
                              <Cancel className="text-gray-600" fontSize="small" />
                            )}
                          </TableCell>
                          <TableCell>
                            <Chip 
                              label={pred.prediction}
                              size="small"
                              className={pred.prediction === 'attack' ? 'bg-red-600 text-white' : 'bg-green-600 text-white'}
                            />
                          </TableCell>
                          <TableCell className="text-white">
                            {(pred.confidence * 100).toFixed(1)}%
                          </TableCell>
                          <TableCell className="text-gray-300">
                            {pred.vote_weight.toFixed(3)}
                            {pred.is_specialist && (
                              <Typography variant="caption" className="text-cyan-400 block">
                                ({(pred.category_expertise * 100).toFixed(1)}% expertise)
                              </Typography>
                            )}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </Paper>
            </Box>
          )}
        </DialogContent>
        <DialogActions className="bg-gray-800">
          <Button 
            onClick={() => setConsensusDialog(false)} 
            disabled={predicting}
            className="text-white"
          >
            Close
          </Button>
          {consensusResult && (
            <Button 
              onClick={handleConsensusPredict}
              variant="contained"
              className="bg-cyan-600"
              startIcon={<Timeline />}
            >
              Test Again
            </Button>
          )}
        </DialogActions>
      </Dialog>
    </div>
  )
}

export default ModelManagement
