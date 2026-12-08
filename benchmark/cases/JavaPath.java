@RestController
public class FileController {
    @GetMapping("/download")
    public String download(@RequestParam("file") String file) throws Exception {
        FileInputStream in = new FileInputStream(file);
        return "ok";
    }
}
