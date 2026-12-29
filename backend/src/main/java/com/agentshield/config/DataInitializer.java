package com.agentshield.config;

import com.agentshield.enums.AgentStatus;
import com.agentshield.enums.AgentType;
import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.Role;
import com.agentshield.model.Agent;
import com.agentshield.model.AgentPermissionRecord;
import com.agentshield.model.User;
import com.agentshield.repository.AgentPermissionRepository;
import com.agentshield.repository.AgentRepository;
import com.agentshield.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.Set;

@Component
public class DataInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DataInitializer.class);

    private final AgentRepository agentRepository;
    private final AgentPermissionRepository permissionRepository;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    private final String bootstrapAdminName;
    private final String bootstrapAdminEmail;
    private final String bootstrapAdminPassword;

    public DataInitializer(
            AgentRepository agentRepository,
            AgentPermissionRepository permissionRepository,
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            @Value("${app.bootstrap.admin-name:System Administrator}") String bootstrapAdminName,
            @Value("${app.bootstrap.admin-email:}") String bootstrapAdminEmail,
            @Value("${app.bootstrap.admin-password:}") String bootstrapAdminPassword
    ) {
        this.agentRepository = agentRepository;
        this.permissionRepository = permissionRepository;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.bootstrapAdminName = bootstrapAdminName;
        this.bootstrapAdminEmail = bootstrapAdminEmail;
        this.bootstrapAdminPassword = bootstrapAdminPassword;
    }

    @Override
    public void run(String... args) {
        seedAgent(
                "HR Assistant",
                "Handles employee-related information, attendance records, and HR summary reporting.",
                AgentType.HR,
                Set.of(Permission.READ_EMPLOYEE_DATA, Permission.VIEW_ATTENDANCE, Permission.GENERATE_REPORT)
        );
        seedAgent(
                "Finance Assistant",
                "Handles financial information, budget summaries, and quarterly reporting.",
                AgentType.FINANCE,
                Set.of(Permission.READ_FINANCIAL_DATA, Permission.GENERATE_REPORT)
        );
        seedAgent(
                "Admin Assistant",
                "Handles administrative operations, agent registry oversight, permissions, and internal notifications.",
                AgentType.ADMIN,
                Set.of(Permission.MANAGE_AGENTS, Permission.MANAGE_PERMISSIONS, Permission.GENERATE_REPORT, Permission.SEND_NOTIFICATION)
        );

        // Optional env-driven bootstrap admin (no hardcoded passwords in source code)
        if (!bootstrapAdminEmail.isBlank() && !bootstrapAdminPassword.isBlank()) {
            String normalized = bootstrapAdminEmail.trim().toLowerCase();
            if (!userRepository.existsByEmailIgnoreCase(normalized)) {
                User admin = new User();
                admin.setName(bootstrapAdminName);
                admin.setEmail(normalized);
                admin.setPassword(passwordEncoder.encode(bootstrapAdminPassword));
                admin.setRole(Role.ADMIN);
                userRepository.save(admin);
                log.info("Initialized bootstrap ADMIN user from environment variables.");
            }
        }
    }

    private void seedAgent(String name, String description, AgentType type, Set<Permission> permissions) {
        Agent agent = agentRepository.findByNameIgnoreCase(name).orElse(null);
        if (agent == null) {
            agent = new Agent();
            agent.setName(name);
            agent.setDescription(description);
            agent.setType(type);
            agent.setStatus(AgentStatus.ACTIVE);
            agent.setPermissions(permissions);
            agent.setRiskLevel(RiskLevel.LOW);
            agent.setTotalInteractions(0);
            agent.setCreatedAt(Instant.now());
            agent.setUpdatedAt(Instant.now());
            agent = agentRepository.save(agent);
            log.info("Seeded default agent: {}", name);
        }

        if (permissionRepository.findByAgentId(agent.getId()).isEmpty()) {
            permissionRepository.save(new AgentPermissionRecord(agent.getId(), agent.getPermissions(), "system-init"));
        }
    }
}
