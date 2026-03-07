version = "0.1.0"
description = "ADB Connect Extension for ZAP"

zapAddOn {
    addOnName.set("ADB Connect")
    zapVersion.set("2.14.0")

    manifest {
        author.set("Dhyan Sagar")
    }
}

crowdin {
    configuration {
        val resourcesPath = "org/zaproxy/addon/${zapAddOn.addOnId.get()}/resources/"
        tokens.put("%messagesPath%", resourcesPath)
        tokens.put("%helpPath%", resourcesPath)
    }
}
