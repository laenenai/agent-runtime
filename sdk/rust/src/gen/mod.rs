// Code generated from the app-runtime-v1 contract commit 04ffc0cd337f909d2259ddaddc5525c1dd38c610; must not be edited.
pub mod app {
    pub mod agents {
        pub mod v1 {
            include!("app.agents.v1.rs");
        }
    }
    pub mod connections {
        pub mod v1 {
            include!("app.connections.v1.rs");
        }
    }
    pub mod files {
        pub mod v1 {
            include!("app.files.v1.rs");
        }
    }
    pub mod memory {
        pub mod v1 {
            include!("app.memory.v1.rs");
        }
    }
    pub mod skills {
        pub mod v1 {
            include!("app.skills.v1.rs");
        }
    }
    pub mod threads {
        pub mod v1 {
            include!("app.threads.v1.rs");
        }
    }
    pub mod v1 {
        include!("app.v1.rs");
    }
}
pub mod laenenai {
    pub mod agentruntime {
        pub mod connections {
            pub mod v1 {
                include!("laenenai.agentruntime.connections.v1.rs");
            }
        }
        pub mod jobs {
            pub mod v1 {
                include!("laenenai.agentruntime.jobs.v1.rs");
            }
        }
        pub mod threads {
            pub mod v1 {
                include!("laenenai.agentruntime.threads.v1.rs");
            }
        }
        pub mod v1 {
            include!("laenenai.agentruntime.v1.rs");
        }
    }
}
