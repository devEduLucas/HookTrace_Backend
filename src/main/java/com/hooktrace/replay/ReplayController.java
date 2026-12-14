package com.hooktrace.replay;

import com.hooktrace.replay.ReplayDtos.ReplayAttemptPageResponse;
import com.hooktrace.replay.ReplayDtos.ReplayAttemptResponse;
import com.hooktrace.replay.ReplayDtos.ReplayRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ReplayController {

    private final ReplayService replayService;

    public ReplayController(ReplayService replayService) {
        this.replayService = replayService;
    }

    @PostMapping("/api/v1/events/{eventId}/replay")
    @ResponseStatus(HttpStatus.CREATED)
    public ReplayAttemptResponse replay(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable long eventId,
            @Valid @RequestBody(required = false) ReplayRequest request
    ) {
        return replayService.replay(userId(jwt), eventId, request);
    }

    @GetMapping("/api/v1/events/{eventId}/replays")
    public ReplayAttemptPageResponse list(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable long eventId,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size
    ) {
        return replayService.list(userId(jwt), eventId, page, size);
    }

    @GetMapping("/api/v1/replays/{attemptId}")
    public ReplayAttemptResponse get(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable long attemptId
    ) {
        return replayService.get(userId(jwt), attemptId);
    }

    private static long userId(Jwt jwt) {
        return Long.parseLong(jwt.getSubject());
    }
}
