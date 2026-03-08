version = "1.0.0"
description = "Advanced ADB Proxy and Certificate Manager for Android Interception (supports Windows, Mac Silicon, and Linux)."

zapAddOn {
    addOnName.set("ADB Connect")
    zapVersion.set("2.14.0")

    manifest {
        author.set("dhyansagar (0xShadowRoot)")
    }
}

crowdin {
    configuration {
        val resourcesPath = "org/zaproxy/addon/${zapAddOn.addOnId.get()}/resources/"
        tokens.put("%messagesPath%", resourcesPath)
        tokens.put("%helpPath%", resourcesPath) // If this is here, help files are expected
    }
}

dependencies {
    zapAddOn("commonlib")
    zapAddOn("network")

    testImplementation(project(":testutils"))
}
