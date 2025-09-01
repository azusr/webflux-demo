package com.demo.webflux.controller;

import com.demo.webflux.util.JwtUtil;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.List;

@RestController
public class AuthController {

    @PostMapping("/login")
    public Mono<String> login(@RequestParam String username, @RequestParam String password) {
        // 演示，不做真实验证
        List<String> roles = username.equals("admin") ? List.of("ROLE_ADMIN") : List.of("ROLE_USER");
        String token = JwtUtil.generateToken(username, roles);
        return Mono.just(token);
    }

    @GetMapping("/sse")
    public Flux<String> sseEndpoint(Authentication auth) {
        return Flux.interval(Duration.ofSeconds(1))
                .map(i -> "SSE Event " + i + " for user=" + auth.getName())
                .take(10); // 最多发10条
    }

    @GetMapping("/admin/dashboard")
    public Mono<String> adminDashboard(Authentication auth) {
        return Mono.just("Hello Admin " + auth.getName());
    }

    @GetMapping("/user/profile")
    @PreAuthorize("hasAnyRole('USER','ADMIN')")
    public Mono<String> userProfile(Authentication auth) {
        return Mono.just("Hello " + auth.getName());
    }
}
