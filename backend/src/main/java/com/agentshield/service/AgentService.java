package com.agentshield.service;

import com.agentshield.dto.AgentRequest;
import com.agentshield.enums.AgentStatus;
import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import com.agentshield.exception.BadRequestException;
import com.agentshield.exception.ResourceNotFoundException;
import com.agentshield.model.Agent;
import com.agentshield.model.AgentPermissionRecord;
import com.agentshield.repository.AgentPermissionRepository;
import com.agentshield.repository.AgentRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@Service
public class AgentService {

    private final AgentRepository agentRepository;
    private final AgentPermissionRepository permissionRepository;

    public AgentService(AgentRepository agentRepository, AgentPermissionRepository permissionRepository) {
        this.agentRepository = agentRepository;
        this.permissionRepository = permissionRepository;
    }

    public List<Agent> findAll() {
        return agentRepository.findAll();
    }

    public Agent findById(String id) {
        return agentRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("AI Agent not found with id: " + id));
    }

    public Agent findByName(String name) {
        return agentRepository.findByNameIgnoreCase(name)
                .orElseThrow(() -> new ResourceNotFoundException("AI Agent not found with name: " + name));
    }

    public Agent create(AgentRequest request, String actorEmail) {
        if (agentRepository.existsByNameIgnoreCase(request.getName().trim())) {
            throw new BadRequestException("An agent named '" + request.getName().trim() + "' already exists");
        }
        Agent agent = new Agent();
        agent.setName(request.getName().trim());
        agent.setDescription(request.getDescription().trim());
        agent.setType(request.getType());
        agent.setStatus(request.getStatus() != null ? request.getStatus() : AgentStatus.ACTIVE);
        Set<Permission> perms = request.getPermissions() != null ? new HashSet<>(request.getPermissions()) : new HashSet<>();
        agent.setPermissions(perms);
        agent.setRiskLevel(RiskLevel.LOW);
        agent.setTotalInteractions(0);
        agent.setCreatedAt(Instant.now());
        agent.setUpdatedAt(Instant.now());

        Agent saved = agentRepository.save(agent);
        permissionRepository.save(new AgentPermissionRecord(saved.getId(), perms, actorEmail));
        return saved;
    }

    public Agent update(String id, AgentRequest request, String actorEmail) {
        Agent agent = findById(id);
        String newName = request.getName().trim();
        if (!agent.getName().equalsIgnoreCase(newName) && agentRepository.existsByNameIgnoreCase(newName)) {
            throw new BadRequestException("Another agent already uses the name '" + newName + "'");
        }
        agent.setName(newName);
        agent.setDescription(request.getDescription().trim());
        agent.setType(request.getType());
        if (request.getStatus() != null) {
            agent.setStatus(request.getStatus());
        }
        if (request.getPermissions() != null) {
            agent.setPermissions(new HashSet<>(request.getPermissions()));
            syncPermissionRecord(agent.getId(), agent.getPermissions(), actorEmail);
        }
        agent.setUpdatedAt(Instant.now());
        return agentRepository.save(agent);
    }

    public Agent updateStatus(String id, AgentStatus status) {
        Agent agent = findById(id);
        agent.setStatus(status);
        agent.setUpdatedAt(Instant.now());
        return agentRepository.save(agent);
    }

    public void delete(String id) {
        Agent agent = findById(id);
        permissionRepository.deleteByAgentId(agent.getId());
        agentRepository.delete(agent);
    }

    public Set<Permission> getAuthoritativePermissions(String agentId) {
        return permissionRepository.findByAgentId(agentId)
                .map(AgentPermissionRecord::getPermissions)
                .orElseGet(() -> findById(agentId).getPermissions());
    }

    public AgentPermissionRecord updatePermissions(String agentId, Set<Permission> permissions, String actorEmail) {
        Agent agent = findById(agentId);
        Set<Permission> safePerms = permissions != null ? new HashSet<>(permissions) : new HashSet<>();
        agent.setPermissions(safePerms);
        agent.setUpdatedAt(Instant.now());
        agentRepository.save(agent);
        return syncPermissionRecord(agentId, safePerms, actorEmail);
    }

    public void recordAgentActivity(Agent agent, RiskLevel interactionRisk) {
        agent.setTotalInteractions(agent.getTotalInteractions() + 1);
        agent.setLastActivity(Instant.now());
        // Track highest recent exposure level conservatively (without permanent panic)
        if (interactionRisk == RiskLevel.CRITICAL || interactionRisk == RiskLevel.HIGH) {
            agent.setRiskLevel(interactionRisk);
        } else if (agent.getRiskLevel() == null) {
            agent.setRiskLevel(RiskLevel.LOW);
        }
        agent.setUpdatedAt(Instant.now());
        agentRepository.save(agent);
    }

    private AgentPermissionRecord syncPermissionRecord(String agentId, Set<Permission> perms, String actorEmail) {
        AgentPermissionRecord record = permissionRepository.findByAgentId(agentId)
                .orElse(new AgentPermissionRecord(agentId, perms, actorEmail));
        record.setPermissions(new HashSet<>(perms));
        record.setUpdatedBy(actorEmail);
        record.setUpdatedAt(Instant.now());
        return permissionRepository.save(record);
    }
}
