import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;

class SupportController {

    boolean isAdmin(HttpServletRequest request) {
        // ruleid: authguard.role-from-request-header
        return "ADMIN".equalsIgnoreCase(request.getHeader("X-User-Role"));
    }

    long caller(HttpServletRequest request) {
        // ruleid: authguard.role-from-request-header
        return Long.parseLong(request.getHeader("X-User-Id"));
    }

    @GetMapping("/support")
    // ruleid: authguard.role-from-request-header
    String support(@RequestHeader("X-Roles") String roles) {
        return roles;
    }

    String correlation(HttpServletRequest request) {
        // ok: authguard.role-from-request-header
        return request.getHeader("X-Request-Id");
    }

    @GetMapping("/lang")
    // ok: authguard.role-from-request-header
    String language(@RequestHeader("Accept-Language") String language) {
        return language;
    }
}
