import java.sql.*;

@RestController
public class UserController {
    private final Connection conn = null;

    @GetMapping("/user")
    public String user(@RequestParam("id") String id) throws Exception {
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE id = " + id);
        return "ok";
    }
}
