description = "Sets the proxy and injects the ZAP Root CA into the system trust store of Android devices over ADB."

zapAddOn {
    addOnName.set("ADB Connect")

    manifest {
        author.set("dhyansagar (0xShadowRoot)")
        repo.set("https://github.com/0xShadowRoot/OWASP-ZAP-ADB-Connect")
        dependencies {
            addOns {
                register("network") {
                    version.set(">= 0.2.0")
                }
            }
        }
    }

    apiClientGen {
        api.set("org.zaproxy.addon.adbconnect.AdbConnectApi")
        messages.set(file("src/main/resources/org/zaproxy/addon/adbconnect/resources/Messages.properties"))
    }
}

crowdin {
    configuration {
        val resourcesPath = "org/zaproxy/addon/${zapAddOn.addOnId.get()}/resources/"
        tokens.put("%messagesPath%", resourcesPath)
        tokens.put("%helpPath%", resourcesPath)
    }
}

dependencies {
    zapAddOn("network")

    testImplementation(project(":testutils"))
}
