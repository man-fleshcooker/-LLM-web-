@RestController
public class PingController {
    @GetMapping("/ping")
    public String ping(@RequestParam("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }
}
