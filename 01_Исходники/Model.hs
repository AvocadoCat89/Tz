module Model where

-- Четыре категории тяжести из задания.
data Severity
    = Catastrophic
    | Hazardous
    | Major
    | Minor
    deriving (Eq, Show)

-- Локальные последствия относятся к компоненту, системные — к БАС или полётному заданию.
data ConsequenceScope
    = Local
    | Systemic
    deriving (Eq, Show)

-- Действие на ветви дерева. LimitConsequences обозначает третий барьер.
data Mitigation
    = Failover
    | Isolation
    | Reconfiguration
    | GracefulDegradation
    | SafeState
    | LimitConsequences
    deriving (Eq, Show)

-- Ранг угрозы соответствует уровню её опасности.
data ThreatRank
    = Low
    | Medium
    | High
    deriving (Eq, Show)

-- Последствие конечного состояния с указанием масштаба и тяжести.
data Consequence = Consequence
    { consequenceName     :: String
    , consequenceScope    :: ConsequenceScope
    , consequenceSeverity :: Severity
    }
    deriving (Eq, Show)

-- Пять оценок ущерба по шкале от 1 до 5.
data Damage = Damage
    { financialDamage   :: Int
    , reputationDamage  :: Int
    , operationalDamage :: Int
    , legalDamage       :: Int
    , informationDamage :: Int
    }
    deriving (Eq, Show)

-- Работоспособность БАС и результат атаки описаны отдельно. Например,
-- аппарат может продолжать полёт при утечке данных.
data SystemState = SystemState
    { missionAvailable    :: Bool
    , controlAvailable    :: Bool
    , telemetryAvailable  :: Bool
    , navigationAvailable :: Bool
    , attackRepelled      :: Bool
    }
    deriving (Eq, Show)

-- Триггер хранится в описании атаки. Его используют и анализ маршрутов,
-- и отрисовка листьев, чтобы одинаково отличать отказ от успеха.
type FailureTrigger = SystemState -> Bool

-- Конечное состояние может иметь последствия и при успешном исходе.
data Outcome = Outcome
    { outcomeName         :: String
    , outcomeState        :: SystemState
    , outcomeConsequences :: [Consequence]
    , outcomeDamage       :: Maybe Damage  -- оценка ущерба (Just для отказа, Nothing для успеха)
    }
    deriving (Eq, Show)

data Metric
    = TrackError | AltitudeError | GroundSpeedError | AirSpeedError | CourseError
    | PitchError | RollError | YawError | SatelliteCount | GnssQuality | GnssInvalid
    | Charge | Supply | Cell | Current | Power | Endurance
    | MotorTemp | EscTemp | CpuTemp | Load | ModeMismatch | Warnings
    | CameraAngleError | CameraZoomError | PayloadFault
    | VideoMissing | CameraHeartbeatMissing | CameraCurrent | CameraTrip
    | LatitudeError | LongitudeError | ChargeDrop
    | PacketLoss | PriorityLoss | Delay | Integrity | Exposure | SensorDelta
    | IdentityConflict | NeighborMismatch | PortSupply | CommandAge | Separation
    deriving (Eq, Enum, Bounded, Show)

-- Событие задаёт развилку маршрута, Outcome завершает маршрут.
data Gate
    = Certain | Primary | Secondary | Residual | Detected | Recovered | Contained
    | UsbBlocked | UsbPowerOff | UsbOvervoltage | UsbPowerProtection | UsbBoardSurvives
    | AirframeMode | NonAutonomousResponse | AutonomousResponse
    | PayloadType | LeastPrivilege | UsbImpact | KeyModule | KeyErasure | KeyTimeout | CheckFlight Metric
    deriving (Eq, Show)

data EventTree
    = Event
        { eventName     :: String
        , eventState    :: Maybe SystemState -- состояние перед выбором ветви, если задано
        , eventGate     :: Gate
        , eventBranches :: [Branch]
        }
    | End Outcome
    deriving (Eq, Show)

-- Вероятность ветви условна относительно достижения её узла.
data Branch = Branch
    { branchLabel       :: String
    , branchProbability :: Double           -- вероятность перехода по данной ветви (от 0 до 1)
    -- Just означает, что на этой ветви защитное действие сработало.
    , branchMitigation  :: Maybe Mitigation
    , branchNext        :: EventTree
    }
    deriving (Eq, Show)

-- Инициирующее событие, ранг угрозы и реакция БАС.
data Attack = Attack
    { attackName           :: String
    , attackRank           :: ThreatRank
    , attackFailureTrigger :: FailureTrigger
    , attackTree           :: EventTree
    }

-- Числовой ранг R по методике.
rankValue :: ThreatRank -> Double
rankValue Low    = 1
rankValue Medium = 2
rankValue High   = 3

-- При равных весах оценка U равна среднему баллу.
damageValue :: Damage -> Double
damageValue damage =
    fromIntegral total / 5
  where
    total =
        financialDamage damage
        + reputationDamage damage
        + operationalDamage damage
        + legalDamage damage
        + informationDamage damage

-- Подписи способов защиты для консоли и схем.
mitigationLabel :: Mitigation -> String
mitigationLabel Failover            = "Переключение на резерв"
mitigationLabel Isolation           = "Изоляция"
mitigationLabel Reconfiguration     = "Реконфигурация"
mitigationLabel GracefulDegradation = "Контролируемая деградация"
mitigationLabel SafeState           = "Безопасное состояние"
mitigationLabel LimitConsequences   = "Ограничение последствий"
