const sogenV64 = {
    instances: new Map(),
    nextHandle: 1,
    cpuClass: undefined,
    module: undefined,
    loadError: undefined,
    yieldChannel: undefined,

    yieldToHost() {
        if (ENVIRONMENT_IS_NODE) {
            return new Promise(resolve => setImmediate(resolve));
        }
        this.yieldChannel ??= new MessageChannel();
        return new Promise(resolve => {
            this.yieldChannel.port1.onmessage = () => resolve();
            this.yieldChannel.port2.postMessage(0);
        });
    },

    async load() {
        const loaderPath = locateFile("v64-cpu/tools/v64-cpu.mjs");
        const wasmPath = locateFile("v64-cpu/v64-cpu.wasm");
        let loaderUrl;
        let bytes;
        if (ENVIRONMENT_IS_NODE) {
            loaderUrl = require("node:url").pathToFileURL(loaderPath).href;
            bytes = require("node:fs/promises").readFile(wasmPath);
        }
        else {
            loaderUrl = new URL(loaderPath, globalThis.location.href).href;
            bytes = fetch(wasmPath).then(response => {
                if (!response.ok) {
                    throw new Error("v64 Wasm fetch failed with HTTP " + response.status);
                }
                return response.arrayBuffer();
            });
        }
        const [loader, module] = await Promise.all([
            import(loaderUrl),
            bytes.then(buffer => WebAssembly.compile(buffer)),
        ]);
        this.cpuClass = loader.V64Cpu;
        this.module = module;
    },

    bytes(pointer, length) {
        const offset = typeof pointer === "bigint" ? Number(pointer) : pointer >>> 0;
        if (!Number.isSafeInteger(offset) || offset < 0 || length > HEAPU8.length - offset) {
            throw new RangeError("v64 bridge buffer is outside Sogen memory");
        }
        return HEAPU8.subarray(offset, offset + length);
    },

    create(ramSize, jit, bridge, buffer) {
        if (this.loadError) {
            throw this.loadError;
        }
        if (this.nextHandle > 0x7fffffff) {
            throw new Error("v64 bridge handle space exhausted");
        }
        const cpu = new this.cpuClass(this.module, {
            ramSize,
            jit: Boolean(jit),
            mmio: (address, bytes, write) => {
                if (write) {
                    this.bytes(buffer, bytes.length).set(bytes);
                }
                if (!_sogen_v64_access_mmio(bridge, address, bytes.length, Number(write))) {
                    return false;
                }
                if (!write) {
                    bytes.set(this.bytes(buffer, bytes.length));
                }
                return true;
            },
        });
        const handle = this.nextHandle++;
        this.instances.set(handle, cpu);
        return handle;
    },

    call(handle, operation) {
        try {
            const cpu = this.instances.get(handle);
            if (!cpu) {
                throw new Error("Invalid v64 CPU handle");
            }
            operation(cpu);
            return 1;
        }
        catch (error) {
            console.error("v64 bridge:", error);
            return 0;
        }
    },
};

const sogenV64PreRun = Module["preRun"];
Module["preRun"] = typeof sogenV64PreRun === "function" ? [sogenV64PreRun] : (sogenV64PreRun ?? []);
Module["preRun"].push(() => {
    addRunDependency("sogen-v64");
    sogenV64.load().catch(error => {
        sogenV64.loadError = error;
    }).finally(() => removeRunDependency("sogen-v64"));
});
