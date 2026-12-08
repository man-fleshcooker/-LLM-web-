@RestController
public class ProxyController {
    @GetMapping("/proxy")
    public String proxy(@RequestParam("url") String url) throws Exception {
        new URL(url).openStream();
        return "ok";
    }
}
