@RestController
public class SafeController {
    @GetMapping("/user")
    public String user(@RequestParam("id") String id) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, id);
        ResultSet rs = ps.executeQuery();
        return "ok";
    }
}
