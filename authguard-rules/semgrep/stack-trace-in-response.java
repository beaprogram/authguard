import java.io.PrintWriter;
import java.io.StringWriter;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

@RestControllerAdvice
class LeakyHandler extends ResponseEntityExceptionHandler {

    @ExceptionHandler(Exception.class)
    ProblemDetail unexpected(Exception e) {
        ProblemDetail body = ProblemDetail.forStatusAndDetail(HttpStatus.INTERNAL_SERVER_ERROR, "error");
        // ruleid: authguard.stack-trace-in-response
        body.setProperty("exception", e.getClass().getName());
        StringWriter trace = new StringWriter();
        // ruleid: authguard.stack-trace-in-response
        e.printStackTrace(new PrintWriter(trace));
        body.setProperty("trace", trace.toString());
        return body;
    }
}

@RestControllerAdvice
class SafeHandler {

    @ExceptionHandler(Exception.class)
    ProblemDetail unexpected(Exception e) {
        // ok: authguard.stack-trace-in-response
        return ProblemDetail.forStatusAndDetail(HttpStatus.INTERNAL_SERVER_ERROR, "An unexpected error occurred");
    }
}

class BatchJob {

    void run(Exception e) {
        // ok: authguard.stack-trace-in-response
        e.printStackTrace(new PrintWriter(new StringWriter()));
    }
}
