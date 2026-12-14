package com.hooktrace.webhook;

import com.hooktrace.webhook.WebhookEventDtos.IngestedEventResponse;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/ingest")
public class WebhookIngestionController {

    private final WebhookIngestionService ingestionService;

    public WebhookIngestionController(WebhookIngestionService ingestionService) {
        this.ingestionService = ingestionService;
    }

    /**
     * This endpoint intentionally accepts any HTTP method. It is public so that
     * third-party services can deliver webhooks without a HookTrace account.
     */
    @RequestMapping("/{publicToken}")
    public ResponseEntity<IngestedEventResponse> capture(
            @PathVariable String publicToken,
            HttpServletRequest request
    ) {
        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .body(ingestionService.capture(publicToken, request));
    }
}
