fn main() {
    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("net_swiss_knife.ico");
        res.set("ProductName", "Wei的網路小工具");
        res.set(
            "FileDescription",
            "Wei的網路小工具 - 網路檢測與障礙排除工具",
        );
        res.set("CompanyName", "新北市立正德國民中學 林明緯");
        res.set(
            "LegalCopyright",
            "Copyright © 2026 林明緯. All Rights Reserved.",
        );
        res.set("FileVersion", "0.1.0");
        res.set("ProductVersion", "0.1.0");
        res.compile().unwrap();
    }
}
