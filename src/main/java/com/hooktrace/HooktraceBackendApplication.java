package com.hooktrace;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableAsync;

@SpringBootApplication
@EnableAsync
public class HooktraceBackendApplication {

    public static void main(String[] args) {
        SpringApplication.run(HooktraceBackendApplication.class, args);
    }
}
