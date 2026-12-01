package dev.narada.api;

import java.util.Map;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.server.ResponseStatusException;

@RestControllerAdvice
public class ApiErrors {
    private ResponseEntity<Map<String, String>> error(int status, String message) {
        return ResponseEntity.status(status).body(Map.of("error", message));
    }

    @ExceptionHandler(AuthenticationException.class)
    ResponseEntity<?> auth() { return error(401, "Invalid credentials"); }

    @ExceptionHandler({
            MethodArgumentNotValidException.class,
            HttpMessageNotReadableException.class,
            MethodArgumentTypeMismatchException.class,
            IllegalArgumentException.class
    })
    ResponseEntity<?> invalid() { return error(400, "Invalid request"); }

    @ExceptionHandler(SecurityException.class)
    ResponseEntity<?> forbidden() { return error(403, "Access denied"); }

    @ExceptionHandler(DataIntegrityViolationException.class)
    ResponseEntity<?> conflict() { return error(409, "Resource conflicts with existing state"); }

    @ExceptionHandler(DataAccessException.class)
    ResponseEntity<?> unavailable() { return error(503, "Database unavailable"); }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<?> status(ResponseStatusException exception) {
        int code = exception.getStatusCode().value();
        return error(code, switch (code) {
            case 400 -> "Invalid request";
            case 401 -> "Authentication required";
            case 403 -> "Access denied";
            case 404 -> "Resource not found";
            case 409 -> "State conflict";
            case 429 -> "Rate limit exceeded";
            case 503 -> "Dependency unavailable";
            default -> "Request could not be completed";
        });
    }
}
