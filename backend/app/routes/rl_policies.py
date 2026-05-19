"""Reinforcement Learning API routes"""
from fastapi import APIRouter, HTTPException
from typing import Dict, Any
from datetime import datetime
import random

router = APIRouter()

# Mock RL policies database
POLICIES_DB = {
    "ppo_v1": {
        "id": "ppo_v1",
        "name": "PPO Attack Mitigation",
        "algorithm": "Proximal Policy Optimization",
        "status": "deployed",
        "avg_reward": 85.3,
        "episodes_trained": 10000,
        "created_at": "2025-11-10T10:00:00Z"
    },
    "dqn_v1": {
        "id": "dqn_v1",
        "name": "DQN Threat Response",
        "algorithm": "Deep Q-Network",
        "status": "deployed",
        "avg_reward": 78.6,
        "episodes_trained": 8500,
        "created_at": "2025-11-09T15:30:00Z"
    },
    "a3c_v1": {
        "id": "a3c_v1",
        "name": "A3C Traffic Control",
        "algorithm": "Advantage Actor-Critic",
        "status": "training",
        "avg_reward": 82.1,
        "episodes_trained": 5000,
        "created_at": "2025-11-12T08:00:00Z"
    }
}

@router.get("/policies")
async def list_policies():
    """List all RL policies"""
    return {
        "policies": list(POLICIES_DB.values()),
        "total": len(POLICIES_DB)
    }

@router.get("/policies/{policy_id}")
async def get_policy(policy_id: str):
    """Get specific RL policy"""
    if policy_id not in POLICIES_DB:
        raise HTTPException(status_code=404, detail=f"Policy {policy_id} not found")
    return POLICIES_DB[policy_id]

@router.post("/simulate")
async def simulate_policy(config: Dict[str, Any]):
    """
    Run RL policy simulation
    """
    policy_id = config.get("policy_id")
    num_episodes = config.get("episodes", 100)
    
    if policy_id not in POLICIES_DB:
        raise HTTPException(status_code=404, detail=f"Policy {policy_id} not found")
    
    # Generate mock simulation results
    episode_rewards = []
    avg_cumulative = 0
    
    for i in range(num_episodes):
        # Simulate increasing reward with some noise
        base_reward = 50 + (i / num_episodes) * 40
        noise = random.uniform(-10, 10)
        reward = max(0, min(100, base_reward + noise))
        
        avg_cumulative = (avg_cumulative * i + reward) / (i + 1) if i > 0 else reward
        
        episode_rewards.append({
            "episode": i + 1,
            "reward": round(reward, 2),
            "avg_reward": round(avg_cumulative, 2)
        })
    
    # Calculate statistics
    rewards = [ep["reward"] for ep in episode_rewards]
    avg_reward = sum(rewards) / len(rewards)
    max_reward = max(rewards)
    success_rate = len([r for r in rewards if r > 70]) / len(rewards) * 100
    
    # Generate action distribution
    actions = ["block", "allow", "rate_limit", "inspect"]
    action_distribution = {
        action: random.randint(10, 40) for action in actions
    }
    
    return {
        "policy_id": policy_id,
        "policy_name": POLICIES_DB[policy_id]["name"],
        "episodes": num_episodes,
        "episode_rewards": episode_rewards,
        "statistics": {
            "avg_reward": round(avg_reward, 2),
            "max_reward": round(max_reward, 2),
            "min_reward": round(min(rewards), 2),
            "success_rate": round(success_rate, 1),
            "total_episodes": num_episodes
        },
        "action_distribution": action_distribution,
        "completed_at": datetime.now().isoformat() + "Z"
    }

@router.post("/policies/{policy_id}/deploy")
async def deploy_policy(policy_id: str):
    """Deploy an RL policy"""
    if policy_id not in POLICIES_DB:
        raise HTTPException(status_code=404, detail=f"Policy {policy_id} not found")
    
    POLICIES_DB[policy_id]["status"] = "deployed"
    
    return {
        "status": "success",
        "message": f"Policy {policy_id} deployed successfully",
        "policy": POLICIES_DB[policy_id]
    }
